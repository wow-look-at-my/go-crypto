// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAMessageNobodyKnowsIsAnsweredAndTheConnectionStays(t *testing.T) {
	told := make(chan struct{})
	address := newPeer(t, nil, func(p *peer) error {
		if err := p.welcome(); err != nil {
			return err
		}
		for _, msg := range []any{[]byte{200, 1}, &extInfoMsg{}, &userAuthBannerMsg{Message: "late"}} {
			number := p.writer.seqNum
			var answer unimplementedMsg
			if err := errors.Join(p.send(msg), p.receive(&answer)); err != nil {
				return err
			}
			if answer.Sequence != number {
				return fmt.Errorf("the client does not know message %d, and it was %d", answer.Sequence, number)
			}
		}
		// The channel of this can be closed on the side of the client.
		if err := p.send(&windowAdjustMsg{PeersID: 99, AdditionalBytes: 5}); err != nil {
			return err
		}
		close(told)
		return p.serve()
	})
	client := dialPeer(t, address, peerConfig())
	select {
	case <-told:
	case <-time.After(10 * time.Second):
		require.Fail(t, "the host got no answer")
	}
	ask(t, client, 1000)
}

func TestAHostCanGoALittleOverTheWindow(t *testing.T) {
	data := func(size int) []byte {
		b := make([]byte, 9+size)
		b[0] = msgChannelData
		binary.BigEndian.PutUint32(b[5:], uint32(size))
		return b
	}
	serve := func(over int) func(p *peer) error {
		return func(p *peer) error {
			if err := p.welcome(); err != nil {
				return err
			}
			var open channelOpenMsg
			if err := errors.Join(p.receive(&open), p.send(&channelOpenConfirmMsg{MyWindow: 1000, MaxPacketSize: 1000})); err != nil {
				return err
			}
			for left := int(open.PeersWindow) + over; left > 0; {
				size := min(left, channelMaxPacket+1)
				if err := p.send(data(size)); err != nil && over > channelWindowSize/10 {
					// The client ends the connection.
					return nil
				} else if err != nil {
					return err
				}
				left -= size
			}
			if err := p.send(&channelEOFMsg{}); err != nil {
				return err
			}
			return serveNothing(p)
		}
	}
	client := dialPeer(t, newPeer(t, nil, serve(100)), peerConfig())
	channel, requests, err := client.OpenChannel("session", nil)
	require.NoError(t, err)
	go DiscardRequests(requests)
	// Nothing is read before the host has sent it all, so the window does not grow in between.
	time.Sleep(200 * time.Millisecond)
	n, err := io.Copy(io.Discard, channel)
	require.NoError(t, err)
	assert.EqualValues(t, channelWindowSize+100, n)

	client = dialPeer(t, newPeer(t, nil, serve(channelWindowSize)), peerConfig())
	_, requests, err = client.OpenChannel("session", nil)
	require.NoError(t, err)
	go DiscardRequests(requests)
	assert.ErrorContains(t, client.Wait(), "wrote too much")
}

func TestAnOldHostGetsWhatItCanDo(t *testing.T) {
	offers := func(version string) []string {
		config := Config{}
		config.SetDefaults()
		return (&handshakeTransport{config: &config, serverVersion: []byte(version)}).keyExchanges()
	}
	for version, want := range map[string]bool{
		"SSH-2.0-OpenSSH_6.5": false, "SSH-2.0-OpenSSH_6.6p1 Debian-4": false, "SSH-2.0-OpenSSH_6.6.1p1": true,
		"SSH-2.0-OpenSSH_9.6": true, "SSH-1.99-OpenSSH_6.6": false,
	} {
		assert.Equal(t, want, strings.Contains(strings.Join(offers(version), ","), KeyExchangeCurve25519LibSSH), version)
	}
	algs := &NegotiatedAlgorithms{Read: DirectionAlgorithms{Cipher: "aes256-ctr", MAC: "hmac-sha2-512"}}
	algs.Write = algs.Read
	assert.EqualValues(t, 4096, (&handshakeTransport{serverVersion: []byte("SSH-2.0-Cisco-1.25")}).groupBits(algs))
	assert.Equal(t, algs.groupBits(), (&handshakeTransport{serverVersion: []byte("SSH-2.0-OpenSSH_9.6")}).groupBits(algs))

	long := strings.Repeat("words of the owner ", 100)
	version, err := readVersion(strings.NewReader(long + "\r\nSSH-2.0-host\r\n"))
	require.NoError(t, err)
	assert.Equal(t, "SSH-2.0-host", string(version))
}

func TestAnAcceptedServiceNeedsNoName(t *testing.T) {
	address := newPeer(t, nil, func(p *peer) error {
		var service serviceRequestMsg
		var none userAuthRequestMsg
		err := errors.Join(p.start(), p.receive(&service), p.send([]byte{msgServiceAccept}), p.receive(&none))
		if err != nil {
			return err
		}
		return errors.Join(p.success(), p.serve())
	})
	ask(t, dialPeer(t, address, peerConfig()), 1000)
}

func TestAWayThatTheHostTakesBackIsNotTriedAgain(t *testing.T) {
	asked := 0
	password := RetryableAuthMethod(PasswordCallback(func() (string, error) {
		asked++
		return "wrong", nil
	}), 3)
	err := failPeer(t, peerConfig(password), nil, func(p *peer) error {
		if err := p.welcome("password"); err != nil {
			return err
		}
		if _, err := p.request("password", nil); err != nil {
			return err
		}
		return errors.Join(p.send(&userAuthFailureMsg{Methods: []string{"publickey"}}), serveNothing(p))
	})
	assert.ErrorContains(t, err, "unable to authenticate")
	assert.Equal(t, 1, asked)
}

func TestARefusedTicketLeavesTheOtherWaysTheirAnswers(t *testing.T) {
	oid := &struct {
		OID []byte `sshtype:"60"`
	}{krb5OID}
	for _, refusals := range [][]any{
		{&gssapiErrorMsg{Major: 1, Minor: 2, Message: "no ticket"}}, {&gssapiErrorTokenMsg{[]byte("token")}},
		{&gssapiErrorMsg{Message: "no ticket"}, &gssapiErrorTokenMsg{[]byte("token")}},
	} {
		address := newPeer(t, nil, func(p *peer) error {
			if err := p.welcome("gssapi-with-mic", "password"); err != nil {
				return err
			}
			if _, err := p.request("gssapi-with-mic", nil); err != nil {
				return err
			}
			if err := p.send(oid); err != nil {
				return err
			}
			if _, err := p.readPacket(); err != nil {
				return err
			}
			for _, msg := range append(refusals, &userAuthFailureMsg{Methods: []string{"password"}}) {
				if err := p.send(msg); err != nil {
					return err
				}
			}
			if _, err := p.request("password", nil); err != nil {
				return err
			}
			return errors.Join(p.success(), p.serve())
		})
		ask(t, dialPeer(t, address, peerConfig(GSSAPIWithMICAuthMethod(&fakeGSS{}, "here"), Password("right"))), 1000)
	}
}

// A close of the host, and a write of the client, both come while the client waits for new keys. The read loop answers
// the close, and the new keys come only when it reads on.
func TestABusyConnectionGetsItsNewKeys(t *testing.T) {
	address := newPeer(t, nil, func(p *peer) error {
		if err := p.welcome(); err != nil {
			return err
		}
		var open channelOpenMsg
		if err := errors.Join(p.receive(&open), p.send(&channelOpenConfirmMsg{MyWindow: 1 << 30, MaxPacketSize: 1000})); err != nil {
			return err
		}
		// The client starts the exchange. This host answers only after a close and more than the client buffers.
		packet := []byte{0}
		for packet[0] != msgKexInit {
			var err error
			if packet, err = p.readPacket(); err != nil {
				return err
			}
		}
		packet = bytes.Clone(packet)
		time.Sleep(200 * time.Millisecond)
		if err := p.send(&channelCloseMsg{}); err != nil {
			return err
		}
		for range 10 * chanSize {
			if err := p.send(&pingMsg{[]byte("x")}); err != nil {
				return err
			}
		}
		if err := p.exchangeKeys(packet); err != nil {
			return err
		}
		return serveNothing(p)
	})
	client := dialPeer(t, address, peerConfig())
	channel, requests, err := client.OpenChannel("session", nil)
	require.NoError(t, err)
	go DiscardRequests(requests)
	raw := client.Conn.(*connection).transport
	raw.requestKeyExchange()
	written := make(chan error, 1)
	go func() {
		_, err := io.Copy(channel, endless{})
		written <- err
	}()
	select {
	case err := <-written:
		assert.ErrorIs(t, err, io.EOF)
	case <-time.After(10 * time.Second):
		require.Fail(t, "the connection stands still")
	}
}

type endless struct{}

func (endless) Read(b []byte) (int, error) { return len(b), nil }
