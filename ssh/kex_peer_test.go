// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cryptoServer runs hosts of golang.org/x/crypto/ssh whose sessions send everything back.
func cryptoServer(t *testing.T, change func(*ServerConfig)) (address string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	config := &ServerConfig{}
	config.AddHostKey(newSigner(t))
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
		var msg channelForwardMsg
		err := Unmarshal(request.Payload, &msg)
		_ = request.Reply(err == nil && msg.Rport != 0, nil)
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

func TestTheKeyExchangeOfTheDefaultWorks(t *testing.T) {
	address := cryptoServer(t, func(c *ServerConfig) {
		c.NoClientAuth = true
		c.KeyExchanges = []string{KeyExchangeMLKEM768X25519}
		c.RekeyThreshold = 300_000
	})
	config := peerConfig()
	client := dialPeer(t, address, config)
	assert.Equal(t, KeyExchangeMLKEM768X25519, client.Algorithms().KeyExchange)
	echo(t, client, megabyte)
}

// replySNTRUP is the host side of the hybrid with Streamlined NTRU Prime.
func replySNTRUP(p *peer, x *kexRun, packet []byte) (*kexResult, error) {
	var msg kexShareMsg
	if err := Unmarshal(packet, &msg); err != nil {
		return nil, err
	}
	ciphertext, first, err := sntrup761.Encapsulate(rand.Reader, msg.Share[:sntrup761.PublicKeySize])
	if err != nil {
		return nil, err
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	second, err := curveSecret(key, msg.Share[sntrup761.PublicKeySize:])
	if err != nil {
		return nil, err
	}
	h := crypto.SHA512.New()
	h.Write(first)
	h.Write(second)
	mine := append(ciphertext, key.PublicKey().Bytes()...)
	return p.sign(x, crypto.SHA512, nil, msg.Share, mine, wireString(h.Sum(nil)), msgKexReply)
}

func TestSNTRUPHasItsStandardNameToo(t *testing.T) {
	address := newPeer(t, func(p *peer) {
		p.init.KexAlgos[0], p.reply = KeyExchangeSNTRUP761X25519, replySNTRUP
	}, func(p *peer) error {
		if err := p.welcome(); err != nil {
			return err
		}
		return p.serve()
	})
	client := dialPeer(t, address, peerConfig())
	assert.Equal(t, KeyExchangeSNTRUP761X25519, client.Algorithms().KeyExchange)
	ask(t, client, megabyte/8)
}

// serveAtOnce lets the client in with the method none.
func serveAtOnce(p *peer) error {
	if err := p.welcome(); err != nil {
		return err
	}
	return p.serve()
}

func TestCompressionThatStartsAtOnceLastsOverKeyExchanges(t *testing.T) {
	for _, name := range []string{InsecureCompressionZlib, CompressionZlibOpenSSH} {
		address := newPeer(t, func(p *peer) {
			p.init.CompressionClientServer, p.init.CompressionServerClient = []string{name}, []string{name}
		}, serveAtOnce)
		config := peerConfig()
		config.Compressions = []string{InsecureCompressionZlib, CompressionZlibOpenSSH}
		client := dialPeer(t, address, config)
		assert.Equal(t, name, client.Algorithms().Write.Compression)
		ask(t, client, 100_000)
		for range 3 {
			before := keysOf(client)
			_, _, err := client.SendRequest("rekey", true, nil)
			require.NoError(t, err)
			ask(t, client, 100_000)
			require.Eventually(t, func() bool { return keysOf(client) != before }, 10*time.Second, time.Millisecond)
			ask(t, client, 100_000)
		}
	}
}

func TestAPingGetsAPong(t *testing.T) {
	answered := make(chan struct{})
	address := newPeer(t, nil, func(p *peer) error {
		if err := p.start(); err != nil {
			return err
		}
		info := extInfoMsg{NumExtensions: 1, Payload: append(wireString([]byte(extPing)), wireString([]byte("0"))...)}
		if err := p.send(&info); err != nil {
			return err
		}
		var service serviceRequestMsg
		if err := p.receive(&service); err != nil {
			return err
		}
		if err := p.send(&serviceAcceptMsg{service.Service}); err != nil {
			return err
		}
		if _, err := p.request("none", nil); err != nil {
			return err
		}
		if err := p.success(); err != nil {
			return err
		}
		if err := p.send(&pingMsg{[]byte("are you there")}); err != nil {
			return err
		}
		// The answer and the client's own ping come in any order.
		var got []string
		for range 2 {
			var msg struct {
				Data string `sshtype:"192|193"`
			}
			packet, err := p.readPacket()
			if err != nil {
				return err
			}
			if err := Unmarshal(packet, &msg); err != nil {
				return err
			}
			got = append(got, fmt.Sprintf("%d %s", packet[0], msg.Data))
			if packet[0] == msgPing {
				if err := p.send(&pongMsg{[]byte(msg.Data)}); err != nil {
					return err
				}
			}
		}
		slices.Sort(got)
		if want := []string{"192 and you", "193 are you there"}; !slices.Equal(got, want) {
			return fmt.Errorf("the client sent %q", got)
		}
		close(answered)
		return p.serve()
	})
	client := dialPeer(t, address, peerConfig())
	require.NoError(t, client.Ping([]byte("and you")))
	select {
	case <-answered:
	case <-time.After(10 * time.Second):
		require.Fail(t, "the host got no answer")
	}
	ask(t, client, 1000)

	// This host announced no ping.
	client = dialPeer(t, newPeer(t, nil, serveAtOnce), peerConfig())
	assert.ErrorIs(t, client.Ping(nil), ErrNoPing)
}

func TestAnotherHostKeyIsCheckedAgain(t *testing.T) {
	second := newSigner(t)
	address := newPeer(t, nil, func(p *peer) error {
		if err := p.welcome(); err != nil {
			return err
		}
		p.signer = second
		// The client leaves in the middle of the key exchange.
		if err := p.serve(); err == nil {
			return errors.New("the client went on")
		}
		return nil
	})
	seen := make(chan PublicKey, 4)
	config := peerConfig()
	config.HostKeyCallback = func(_ string, _ net.Addr, key PublicKey) error {
		seen <- key
		if len(seen) > 1 {
			return errors.New("the host changed its key")
		}
		return nil
	}
	client := dialPeer(t, address, config)
	ask(t, client, 1000)
	first := client.HostKey()
	_, _, err := client.SendRequest("rekey", true, nil)
	require.NoError(t, err)
	assert.ErrorContains(t, client.Wait(), "the host changed its key")
	assert.Equal(t, first, <-seen)
	assert.Equal(t, second.PublicKey(), <-seen)
	assert.Equal(t, first, client.HostKey(), "the key is not that of the first key exchange")
}

func TestWritesWaitForASlowKeyExchange(t *testing.T) {
	gate, started := make(chan struct{}), make(chan struct{})
	address := newPeer(t, func(p *peer) {
		p.reply = func(p *peer, x *kexRun, packet []byte) (*kexResult, error) {
			if p.exchanges > 0 {
				close(started)
				<-gate
			}
			return replyCurve25519(p, x, packet)
		}
	}, serveAtOnce)
	client := dialPeer(t, address, peerConfig())
	_, _, err := client.SendRequest("rekey", true, nil)
	require.NoError(t, err)
	<-started
	// The read loop can have to send any of these, so none of them waits.
	for range 2 * maxPendingPackets {
		_, _, err := client.SendRequest("note", false, []byte("x"))
		require.NoError(t, err)
	}
	raw := client.Conn.(*connection).transport
	done := make(chan struct{})
	go func() {
		raw.waitForRoom()
		close(done)
	}()
	select {
	case <-done:
		assert.Fail(t, "data went on with no room for it")
	case <-time.After(100 * time.Millisecond):
	}
	close(gate)
	<-done
	ask(t, client, 1000)

	// Only the package itself starts a key exchange.
	assert.Error(t, raw.writePacket([]byte{msgKexInit}))
	assert.Error(t, raw.writePacket([]byte{msgNewKeys}))
}

func TestAWrongGuessOfTheHostIsSkipped(t *testing.T) {
	address := newPeer(t, func(p *peer) {
		p.init.KexAlgos = []string{KeyExchangeECDHP256, KeyExchangeCurve25519}
		p.init.FirstKexFollows = true
		p.guess = Marshal(&kexShareMsg{[]byte("a guess")})
	}, serveAtOnce)
	config := peerConfig()
	config.KeyExchanges = []string{KeyExchangeCurve25519}
	client := dialPeer(t, address, config)
	ask(t, client, 1000)
}

func TestAKeyExchangeChecksTheHost(t *testing.T) {
	kex := func(change func(*kexReplyMsg)) func(p *peer, x *kexRun, packet []byte) (*kexResult, error) {
		return func(p *peer, x *kexRun, packet []byte) (*kexResult, error) {
			x.conn = changedReply{p.transport, change}
			return replyCurve25519(p, x, packet)
		}
	}
	for _, test := range []struct {
		what   string
		change func(*kexReplyMsg)
		err    string
	}{
		{"another signature", func(m *kexReplyMsg) { m.Signature[len(m.Signature)-1] ^= 1 }, "signature did not verify"},
		{"no signature", func(m *kexReplyMsg) { m.Signature = nil }, "signature parse error"},
		{"bytes after the signature", func(m *kexReplyMsg) { m.Signature = append(m.Signature, 0) }, "signature parse error"},
		{"another kind of signature", func(m *kexReplyMsg) {
			m.Signature = Marshal(&Signature{Format: KeyAlgoRSASHA256, Blob: []byte("x")})
		}, "invalid signature algorithm"},
		{"no host key", func(m *kexReplyMsg) { m.HostKey = nil }, "short"},
		{"a short share", func(m *kexReplyMsg) { m.Share = m.Share[1:] }, "public value is not valid"},
		{"a share of zeros", func(m *kexReplyMsg) { clear(m.Share) }, "public value is not valid"},
		{"another share", func(m *kexReplyMsg) { m.Share[0] ^= 1 }, "signature did not verify"},
	} {
		t.Run(test.what, func(t *testing.T) {
			err := failPeer(t, peerConfig(), func(p *peer) { p.reply = kex(test.change) }, (*peer).start)
			assert.ErrorContains(t, err, test.err)
		})
	}
}

// changedReply is a host that changes its kexReplyMsg.
type changedReply struct {
	packetConn
	change func(*kexReplyMsg)
}

func (c changedReply) writePacket(packet []byte) error {
	var msg kexReplyMsg
	if err := Unmarshal(packet, &msg); err != nil {
		return err
	}
	msg.HostKey, msg.Share, msg.Signature = slices.Clone(msg.HostKey), slices.Clone(msg.Share), slices.Clone(msg.Signature)
	c.change(&msg)
	return c.packetConn.writePacket(Marshal(&msg))
}

func TestABadSizeOfAHybridShareIsAnError(t *testing.T) {
	for _, start := range []startShare{startMLKEM, startMLKEMP256, startSNTRUP} {
		half, err := start(rand.Reader)
		require.NoError(t, err)
		for _, size := range []int{0, curve25519Size, 5000} {
			_, err = half.agree(make([]byte, size))
			assert.ErrorContains(t, err, "wrong length")
		}
		_, err = start(errorReader{})
		assert.Error(t, err)
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("no random bytes") }

func TestABadNumberInDiffieHellmanIsAnError(t *testing.T) {
	half, err := group14.start(rand.Reader)
	require.NoError(t, err)
	for _, bad := range []*big.Int{
		big.NewInt(0), big.NewInt(1), big.NewInt(-5), group14.pMinus1, group14.p, new(big.Int).Lsh(group14.p, 1),
	} {
		_, err := half.agree(mpint(bad)[4:])
		assert.ErrorContains(t, err, "out of bounds")
	}
	_, err = group14.start(errorReader{})
	assert.Error(t, err)

	// A host picks a group that is too small, too large, or has a generator that gives the secret away.
	for _, bad := range []kexGroupMsg{
		{group1.p, big.NewInt(2)}, {new(big.Int).Lsh(group18.p, 8), big.NewInt(2)}, {new(big.Int).Neg(group14.p), big.NewInt(2)},
		{group14.p, big.NewInt(1)}, {group14.p, group14.pMinus1}, {group14.p, big.NewInt(0)},
	} {
		err := failPeer(t, peerConfig(), func(p *peer) {
			p.init.KexAlgos = []string{KeyExchangeDHGEXSHA256}
			p.reply = func(_ *peer, x *kexRun, _ []byte) (*kexResult, error) {
				return nil, errors.Join(x.send(msgKexDHGexGroup, &bad), errors.New("this host stops here"))
			}
		}, (*peer).start)
		assert.ErrorContains(t, err, "ssh: server")
	}
}
