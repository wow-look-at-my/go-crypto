// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompressionThatStartsAtOnceLastsOverKeyExchanges(t *testing.T) {
	for _, name := range []string{InsecureCompressionZlib, CompressionZlibOpenSSH} {
		address := newPeer(t, func(p *peer) {
			p.init.CompressionClientServer, p.init.CompressionServerClient = []string{name}, []string{name}
		}, serveAtOnce)
		config := peerConfig()
		config.Compressions = []string{InsecureCompressionZlib, CompressionZlibOpenSSH}
		client := dialPeer(t, address, config)
		assert.Equal(t, name, client.Conn.(HandshakeMetadata).Algorithms().Write.Compression())
		askPeer(t, client, 100_000)
		for range 3 {
			before := keysOf(client)
			_, _, err := client.SendRequest("rekey", true, nil)
			require.NoError(t, err)
			askPeer(t, client, 100_000)
			require.Eventually(t, func() bool { return keysOf(client) != before }, 10*time.Second, time.Millisecond)
			askPeer(t, client, 100_000)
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
		if err := p.send(&pingMsg{"are you there"}); err != nil {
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
				if err := p.send(&pongMsg{msg.Data}); err != nil {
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
	askPeer(t, client, 1000)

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
	askPeer(t, client, 1000)
	first := client.Conn.(HandshakeMetadata).HostKey()
	_, _, err := client.SendRequest("rekey", true, nil)
	require.NoError(t, err)
	assert.ErrorContains(t, client.Wait(), "the host changed its key")
	assert.Equal(t, first, <-seen)
	assert.Equal(t, second.PublicKey(), <-seen)
	assert.Equal(t, first, client.Conn.(HandshakeMetadata).HostKey(), "the key is not that of the first key exchange")
}

func TestWritesWaitForASlowKeyExchange(t *testing.T) {
	gate, started := make(chan struct{}), make(chan struct{})
	address := newPeer(t, func(p *peer) {
		p.reply = func(p *peer, magics *handshakeMagics) (*kexResult, error) {
			if p.exchanges > 0 {
				close(started)
				<-gate
			}
			return p.serveKex(p.transport, magics)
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
	raw := client.Conn.(*connection).transport.(*handshakeTransport)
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
	askPeer(t, client, 1000)

	// Only the package itself starts a key exchange.
	assert.Error(t, raw.writePacket([]byte{msgKexInit}))
	assert.Error(t, raw.writePacket([]byte{msgNewKeys}))
}

func TestAWrongGuessOfTheHostIsSkipped(t *testing.T) {
	address := newPeer(t, func(p *peer) {
		p.init.KexAlgos = []string{KeyExchangeECDHP256, KeyExchangeCurve25519}
		p.init.FirstKexFollows = true
		p.guess = Marshal(&kexECDHInitMsg{[]byte("a guess")})
	}, serveAtOnce)
	config := peerConfig()
	config.KeyExchanges = []string{KeyExchangeCurve25519}
	client := dialPeer(t, address, config)
	askPeer(t, client, 1000)
}

func TestAKeyExchangeChecksTheHost(t *testing.T) {
	kex := func(change func(*kexECDHReplyMsg)) func(p *peer, magics *handshakeMagics) (*kexResult, error) {
		return func(p *peer, magics *handshakeMagics) (*kexResult, error) {
			return p.serveKex(changedReply{p.transport, change}, magics)
		}
	}
	for _, test := range []struct {
		what   string
		change func(*kexECDHReplyMsg)
		err    string
	}{
		{"another signature", func(m *kexECDHReplyMsg) { m.Signature[len(m.Signature)-1] ^= 1 }, "signature did not verify"},
		{"no signature", func(m *kexECDHReplyMsg) { m.Signature = nil }, "signature parse error"},
		{"bytes after the signature", func(m *kexECDHReplyMsg) { m.Signature = append(m.Signature, 0) }, "signature parse error"},
		{"another kind of signature", func(m *kexECDHReplyMsg) {
			m.Signature = Marshal(&Signature{Format: KeyAlgoRSASHA256, Blob: []byte("x")})
		}, "invalid signature algorithm"},
		{"no host key", func(m *kexECDHReplyMsg) { m.HostKey = nil }, "short"},
		{"a short share", func(m *kexECDHReplyMsg) { m.EphemeralPubKey = m.EphemeralPubKey[1:] }, "public value has wrong length"},
		{"a share of zeros", func(m *kexECDHReplyMsg) { clear(m.EphemeralPubKey) }, "public value is not valid"},
		{"another share", func(m *kexECDHReplyMsg) { m.EphemeralPubKey[0] ^= 1 }, "signature did not verify"},
	} {
		t.Run(test.what, func(t *testing.T) {
			err := failPeer(t, peerConfig(), func(p *peer) { p.reply = kex(test.change) }, (*peer).start)
			assert.ErrorContains(t, err, test.err)
		})
	}
}

// changedReply is a host that changes its kexECDHReplyMsg.
type changedReply struct {
	packetConn
	change func(*kexECDHReplyMsg)
}

func (c changedReply) writePacket(packet []byte) error {
	var msg kexECDHReplyMsg
	if err := Unmarshal(packet, &msg); err != nil {
		return err
	}
	msg.HostKey, msg.EphemeralPubKey, msg.Signature = slices.Clone(msg.HostKey), slices.Clone(msg.EphemeralPubKey), slices.Clone(msg.Signature)
	c.change(&msg)
	return c.packetConn.writePacket(Marshal(&msg))
}

func TestABadSizeOfAHybridShareIsAnError(t *testing.T) {
	for _, name := range []string{KeyExchangeMLKEM768X25519, KeyExchangeMLKEM768P256, KeyExchangeSNTRUP761X25519} {
		for _, size := range []int{0, 32, 5000} {
			err := failPeer(t, configOf(name), func(p *peer) {
				p.init.KexAlgos = []string{name}
				p.reply = func(p *peer, magics *handshakeMagics) (*kexResult, error) {
					return p.serveKex(changedReply{p.transport, func(m *kexECDHReplyMsg) {
						m.EphemeralPubKey = make([]byte, size)
					}}, magics)
				}
			}, (*peer).start)
			assert.ErrorContains(t, err, "wrong length")
		}
		_, err := kexAlgoMap[name].Client(nil, errorReader{}, nil)
		assert.ErrorContains(t, err, "no random bytes")
	}
}

// configOf offers one key exchange.
func configOf(kex string) *ClientConfig {
	config := peerConfig()
	config.KeyExchanges = []string{kex}
	return config
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("no random bytes") }

func TestABadNumberInDiffieHellmanIsAnError(t *testing.T) {
	group1 := kexAlgoMap[InsecureKeyExchangeDH1SHA1].(*dhGroup)
	group14 := kexAlgoMap[KeyExchangeDH14SHA256].(*dhGroup)
	group18 := kexAlgoMap[KeyExchangeDH18SHA512].(*dhGroup)
	half, err := group14.newGSSShare(rand.Reader)
	require.NoError(t, err)
	for _, bad := range []*big.Int{
		big.NewInt(0), big.NewInt(1), big.NewInt(-5), group14.pMinus1, group14.p, new(big.Int).Lsh(group14.p, 1),
	} {
		_, err := half.agree(Marshal(struct{ N *big.Int }{bad})[4:])
		assert.ErrorContains(t, err, "out of bounds")
	}
	_, err = group14.newGSSShare(errorReader{})
	assert.Error(t, err)

	// A host picks a group that is too small, too large, or has a generator that gives the secret away.
	for _, bad := range []kexDHGexGroupMsg{
		{group1.p, big.NewInt(2)}, {new(big.Int).Lsh(group18.p, 8), big.NewInt(2)}, {new(big.Int).Neg(group14.p), big.NewInt(2)},
		{group14.p, big.NewInt(1)}, {group14.p, group14.pMinus1}, {group14.p, big.NewInt(0)},
	} {
		err := failPeer(t, configOf(KeyExchangeDHGEXSHA256), func(p *peer) {
			p.init.KexAlgos = []string{KeyExchangeDHGEXSHA256}
			p.reply = func(p *peer, _ *handshakeMagics) (*kexResult, error) {
				var request kexDHGexRequestMsg
				return nil, errors.Join(p.receive(&request), p.send(&bad), errors.New("this host stops here"))
			}
		}, (*peer).start)
		assert.ErrorContains(t, err, "ssh: server")
	}
}
