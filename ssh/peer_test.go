// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// peer is a server that speaks the protocol packet by packet, so a test can say what no real server says.
type peer struct {
	*transport
	signer AlgorithmSigner
	init   kexInitMsg
	// reply does the server's side of a key exchange. Nil does what the library does.
	reply func(p *peer, magics *handshakeMagics) (*kexResult, error)
	// guess goes after the kexInit, as a server does that guesses the method.
	guess []byte

	clientVersion []byte
	sessionID     []byte
	clientInit    kexInitMsg
	algs          *NegotiatedAlgorithms
	exchanges     int
	// held are packets that came while a key exchange began.
	held [][]byte
}

func newSigner(t *testing.T) AlgorithmSigner {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := NewSignerFromKey(key)
	require.NoError(t, err)
	return signer.(AlgorithmSigner)
}

// newPeer returns the address of a server that runs serve on its first connection. The test fails when serve does.
func newPeer(t *testing.T, change func(*peer), serve func(p *peer) error) (address string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	p := &peer{signer: newSigner(t), init: kexInitMsg{
		KexAlgos:                []string{KeyExchangeCurve25519, kexStrictServer},
		ServerHostKeyAlgos:      []string{KeyAlgoED25519},
		CiphersClientServer:     []string{CipherAES128GCM},
		CiphersServerClient:     []string{CipherAES128GCM},
		MACsClientServer:        []string{HMACSHA256},
		MACsServerClient:        []string{HMACSHA256},
		CompressionClientServer: []string{CompressionNone},
		CompressionServerClient: []string{CompressionNone},
	}}
	if change != nil {
		change(p)
	}
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		p.transport = newTransport(conn, rand.Reader, false)
		done <- serve(p)
	}()
	t.Cleanup(func() {
		listener.Close()
		select {
		case err := <-done:
			require.NoError(t, err, "the server of the test failed")
		case <-time.After(10 * time.Second):
			require.Fail(t, "the server of the test did not end")
		}
	})
	return listener.Addr().String()
}

const peerVersion = "SSH-2.0-peer"

// send sends a message, or a packet as it is.
func (p *peer) send(msg any) error {
	packet, ok := msg.([]byte)
	if !ok {
		return p.writePacket(Marshal(msg))
	}
	if packet[0] == msgNewKeys {
		// The transport takes this message only with new keys.
		p.writer.seqNum++
		err := p.writer.writeCipherPacket(p.writer.seqNum-1, p.bufWriter, rand.Reader, slices.Clone(packet))
		return errors.Join(err, p.bufWriter.Flush())
	}
	return p.writePacket(slices.Clone(packet))
}

func (p *peer) receive(msg any) error {
	packet, err := p.readPacket()
	if err != nil {
		return err
	}
	return Unmarshal(packet, msg)
}

// swapVersions sends the version line and reads the client's.
func (p *peer) swapVersions() (err error) {
	if _, err := io.WriteString(p.Closer.(net.Conn), peerVersion+"\r\n"); err != nil {
		return err
	}
	p.clientVersion, err = readVersion(p.bufReader)
	return err
}

// start does the first key exchange.
func (p *peer) start() error {
	if err := p.swapVersions(); err != nil {
		return err
	}
	return p.exchangeKeys(nil)
}

// exchangeKeys does a key exchange. The packet is the client's kexInit, or nil when it did not come yet.
func (p *peer) exchangeKeys(packet []byte) error {
	mine := Marshal(&p.init)
	if err := p.writePacket(slices.Clone(mine)); err != nil {
		return err
	}
	if p.guess != nil && p.exchanges == 0 {
		if err := p.writePacket(slices.Clone(p.guess)); err != nil {
			return err
		}
	}
	// Data can come before the client's kexInit. It waits for serve.
	for packet == nil || packet[0] != msgKexInit {
		var err error
		if packet, err = p.readPacket(); err != nil {
			return err
		}
		if packet[0] != msgKexInit {
			p.held = append(p.held, packet)
		}
	}
	p.clientInit = kexInitMsg{}
	if err := Unmarshal(packet, &p.clientInit); err != nil {
		return err
	}
	algs, err := findAgreedAlgorithms(false, &p.clientInit, &p.init)
	if err != nil {
		return err
	}
	p.algs = algs
	if p.exchanges == 0 && slices.Contains(p.init.KexAlgos, kexStrictServer) {
		if err := p.setStrictMode(); err != nil {
			return err
		}
	}
	magics := &handshakeMagics{
		clientVersion: p.clientVersion, serverVersion: []byte(peerVersion), clientKexInit: packet, serverKexInit: mine,
	}
	reply := p.reply
	if reply == nil {
		reply = func(p *peer, magics *handshakeMagics) (*kexResult, error) { return p.serveKex(p.transport, magics) }
	}
	result, err := reply(p, magics)
	if err != nil {
		return err
	}
	if p.exchanges == 0 {
		p.sessionID = result.H
	}
	result.SessionID = p.sessionID
	if err := p.prepareKeyChange(algs, result); err != nil {
		return err
	}
	if err := p.writePacket([]byte{msgNewKeys}); err != nil {
		return err
	}
	if packet, err = p.readPacket(); err != nil {
		return err
	}
	if packet[0] != msgNewKeys {
		return unexpectedMessageError(msgNewKeys, packet[0])
	}
	p.setInitialKEXDone()
	p.exchanges++
	return nil
}

// serveKex does the server's side of the negotiated method over conn.
func (p *peer) serveKex(conn packetConn, magics *handshakeMagics) (*kexResult, error) {
	return kexAlgoMap[p.algs.KeyExchange].Server(conn, rand.Reader, magics, p.signer, p.algs.HostKey)
}

// welcome does the first key exchange and refuses the method none, with the methods the server takes.
func (p *peer) welcome(methods ...string) error {
	if err := p.start(); err != nil {
		return err
	}
	var service serviceRequestMsg
	if err := p.receive(&service); err != nil {
		return err
	}
	if err := p.send(&serviceAcceptMsg{service.Service}); err != nil {
		return err
	}
	var none userAuthRequestMsg
	if err := p.receive(&none); err != nil {
		return err
	}
	if none.Method != "none" || none.Service != serviceSSH || none.User != "me" {
		return fmt.Errorf("the first request is %+v", none)
	}
	if len(methods) == 0 {
		return p.success()
	}
	return p.send(&userAuthFailureMsg{Methods: methods})
}

// request reads a request of a method and what comes after the name.
func (p *peer) request(method string, payload any) (userAuthRequestMsg, error) {
	var msg userAuthRequestMsg
	if err := p.receive(&msg); err != nil {
		return msg, err
	}
	if msg.Method != method {
		return msg, fmt.Errorf("got a request of %q, not of %q", msg.Method, method)
	}
	if payload == nil {
		return msg, nil
	}
	return msg, Unmarshal(msg.Payload, payload)
}

// success lets the client in.
func (p *peer) success() error {
	return p.writePacket([]byte{msgUserAuthSuccess})
}

// serve answers each global request with its own data until the client is gone. After one with the name rekey it
// exchanges keys.
func (p *peer) serve() error {
	for {
		var packet []byte
		var err error
		if len(p.held) > 0 {
			packet, p.held = p.held[0], p.held[1:]
		} else if packet, err = p.readPacket(); err != nil {
			// The client closes the connection when the test is over.
			return nil
		}
		switch packet[0] {
		case msgKexInit:
			err = p.exchangeKeys(packet)
		case msgGlobalRequest:
			var msg globalRequestMsg
			if err = Unmarshal(packet, &msg); err == nil && msg.WantReply {
				err = p.send(&globalRequestSuccessMsg{msg.Data})
			}
			if err == nil && msg.Type == "rekey" {
				err = p.exchangeKeys(nil)
			}
		default:
			err = fmt.Errorf("the client sent message %d", packet[0])
		}
		if err != nil {
			return err
		}
	}
}

// serveAtOnce lets the client in with the method none.
func serveAtOnce(p *peer) error {
	if err := p.welcome(); err != nil {
		return err
	}
	return p.serve()
}

// serveNothing reads until the client is gone.
func serveNothing(p *peer) error {
	for {
		if _, err := p.readPacket(); err != nil {
			return nil
		}
	}
}

// peerConfig signs in to a peer, as OpenSSH does.
func peerConfig(auth ...AuthMethod) *ClientConfig {
	return &ClientConfig{
		Config: Config{OpenSSHCompat: true},
		User:   "me", HostKeyCallback: InsecureIgnoreHostKey(), Auth: auth, Timeout: 10 * time.Second,
	}
}

func dialPeer(t *testing.T, address string, config *ClientConfig) *Client {
	t.Helper()
	client, err := Dial("tcp", address, config)
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	return client
}

// keysOf identifies the keys in use. New keys have another.
func keysOf(client *Client) *NegotiatedAlgorithms {
	return client.Conn.(*connection).transport.(*handshakeTransport).algorithms.Load()
}

// testData has a part that compresses well and a part that does not.
func testData(size int) []byte {
	data := bytes.Repeat([]byte("the quick brown fox "), size/40+1)[:size/2]
	noise := make([]byte, size-len(data))
	_, _ = rand.Read(noise)
	return append(data, noise...)
}

// askPeer sends data to a peer that serves, and compares the answer.
func askPeer(t *testing.T, client *Client, size int) {
	t.Helper()
	data := testData(size)
	ok, answer, err := client.SendRequest("echo", true, data)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, data, answer)
}

// failPeer dials a peer that is to be refused, and returns the error. The peer's own error does not count.
func failPeer(t *testing.T, config *ClientConfig, change func(*peer), serve func(p *peer) error) error {
	t.Helper()
	address := newPeer(t, change, func(p *peer) error {
		if err := serve(p); err != nil && !errors.Is(err, io.EOF) {
			t.Logf("the server ended with: %v", err)
		}
		return nil
	})
	client, err := Dial("tcp", address, config)
	if err == nil {
		defer client.Close()
		ended := make(chan error, 1)
		go func() { ended <- client.Wait() }()
		select {
		case err = <-ended:
		case <-time.After(10 * time.Second):
			require.Fail(t, "the connection still stands")
		}
	}
	require.Error(t, err)
	return err
}

// wireString is b with its length before it.
func wireString(b []byte) []byte {
	return appendString(nil, string(b))
}

// echoServer runs servers of the library whose sessions send everything back.
func echoServer(t *testing.T, change func(*ServerConfig)) (address string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	config := &ServerConfig{}
	config.AddHostKey(testSigners["ed25519"])
	change(config)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, channels, requests, err := NewServerConn(conn, config)
				if err != nil {
					return
				}
				go grantForwards(requests)
				for one := range channels {
					go serveEcho(one)
				}
			}()
		}
	}()
	return listener.Addr().String()
}

// grantForwards grants a listener on a port that the client names, and nothing else.
func grantForwards(requests <-chan *Request) {
	for request := range requests {
		var msg struct {
			Addr string
			Port uint32
		}
		err := Unmarshal(request.Payload, &msg)
		_ = request.Reply(err == nil && msg.Port != 0, nil)
	}
}

func serveEcho(one NewChannel) {
	if one.ChannelType() != "session" {
		_ = one.Reject(Prohibited, "only sessions here")
		return
	}
	channel, requests, err := one.Accept()
	if err != nil {
		return
	}
	defer channel.Close()
	for request := range requests {
		_ = request.Reply(request.Type == "exec", nil)
		if request.Type == "exec" {
			go func() {
				_, _ = io.Copy(channel, channel)
				_, _ = channel.SendRequest("exit-status", false, make([]byte, 4))
				_ = channel.Close()
			}()
		}
	}
}

// echo sends data through a session that sends it back.
func echo(t *testing.T, client *Client, size int) {
	t.Helper()
	session, err := client.NewSession()
	require.NoError(t, err)
	defer session.Close()
	data := testData(size)
	session.Stdin = bytes.NewReader(data)
	got, err := session.Output("cat")
	require.NoError(t, err)
	require.True(t, bytes.Equal(data, got), "sent %d bytes and got %d others", len(data), len(got))
}

const megabyte = 1 << 20
