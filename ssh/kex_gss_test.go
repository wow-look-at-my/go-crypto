// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeMIC is the proof of the mechanism of these tests.
func fakeMIC(message []byte) []byte {
	mac := hmac.New(sha256.New, []byte("a key of the ticket"))
	mac.Write(message)
	return mac.Sum(nil)
}

func checkMIC(message, mic []byte) error {
	if !hmac.Equal(fakeMIC(message), mic) {
		return errors.New("wrong MIC")
	}
	return nil
}

// fakeGSS is the client side of a mechanism with a few tokens each way.
type fakeGSS struct {
	weak    bool
	silent  bool
	open    bool
	started int
	deleted int
}

func (g *fakeGSS) InitSecContext(target string, token []byte, _ bool) ([]byte, bool, error) {
	switch string(token) {
	case "":
		if g.silent {
			return nil, true, nil
		}
		g.open = true
		g.started++
		return []byte("hello " + target), true, nil
	case "who are you":
		return []byte("ada"), true, nil
	case "welcome":
		return nil, false, nil
	}
	return nil, false, fmt.Errorf("no such token: %q", token)
}

func (g *fakeGSS) GetMIC(message []byte) ([]byte, error) {
	if !g.open {
		return nil, errors.New("there is no context")
	}
	return fakeMIC(message), nil
}

func (g *fakeGSS) VerifyMIC(message, mic []byte) error { return checkMIC(message, mic) }
func (g *fakeGSS) ContextFlags() (bool, bool)          { return !g.weak, true }

func (g *fakeGSS) DeleteSecContext() error {
	g.open = false
	g.deleted++
	return nil
}

// fakeGSSServer is the host side of the mechanism, for a host of golang.org/x/crypto/ssh.
type fakeGSSServer struct{}

func (fakeGSSServer) AcceptSecContext(token []byte) ([]byte, string, bool, error) {
	switch string(token) {
	case "hello host@here":
		return []byte("who are you"), "", true, nil
	case "ada":
		return []byte("welcome"), "ada", false, nil
	}
	return nil, "", false, errors.New("no such token")
}

func (fakeGSSServer) VerifyMIC(message, mic []byte) error { return checkMIC(message, mic) }
func (fakeGSSServer) DeleteSecContext() error             { return nil }

func TestGSSAPISignsIn(t *testing.T) {
	address := echoServer(t, func(c *ServerConfig) {
		c.GSSAPIWithMICConfig = &GSSAPIWithMICConfig{
			AllowLogin: func(_ ConnMetadata, name string) (*Permissions, error) {
				if name != "ada" {
					return nil, errors.New("who is that")
				}
				return nil, nil
			},
			Server: fakeGSSServer{},
		}
	})
	gss := &fakeGSS{}
	echo(t, dialPeer(t, address, peerConfig(GSSAPIWithMICAuthMethod(gss, "here"))), 1000)
	assert.Equal(t, 1, gss.deleted)

	_, err := Dial("tcp", address, peerConfig(GSSAPIWithMICAuthMethod(gss, "elsewhere")))
	assert.Error(t, err)
	assert.Panics(t, func() { GSSAPIWithMICAuthMethod(nil, "here") })
}

func TestAHostCanRefuseGSSAPI(t *testing.T) {
	oid := &struct {
		OID []byte `sshtype:"60"`
	}{krb5OID}
	for _, test := range []struct {
		replies []any
		err     string
	}{
		{[]any{&userAuthFailureMsg{Methods: []string{"none"}}}, "unable to authenticate"},
		{[]any{&serviceAcceptMsg{"x"}}, "unexpected message type"},
		{[]any{oid, &userAuthGSSAPIToken{[]byte("nonsense")}}, "no such token"},
		{[]any{oid, &userAuthFailureMsg{Methods: []string{"none"}}}, "unable to authenticate"},
		{[]any{oid, &serviceAcceptMsg{"x"}}, "unexpected message type"},
	} {
		err := failPeer(t, peerConfig(GSSAPIWithMICAuthMethod(&fakeGSS{}, "here")), nil, func(p *peer) error {
			if err := p.welcome("gssapi-with-mic"); err != nil {
				return err
			}
			for _, reply := range test.replies {
				if _, err := p.readPacket(); err != nil {
					return err
				}
				if err := p.send(reply); err != nil {
					return err
				}
			}
			return nil
		})
		assert.ErrorContains(t, err, test.err)
	}
}

// replyGSS is the host side of a GSSAPI key exchange. The host key is left out when showKey is false.
func replyGSS(method gssMethod, showKey bool) func(p *peer, magics *handshakeMagics) (*kexResult, error) {
	return func(p *peer, magics *handshakeMagics) (*kexResult, error) {
		packet, err := p.readPacket()
		if err != nil {
			return nil, err
		}
		start, group := method.newShare, []byte(nil)
		if start == nil {
			if packet[0] != msgKexGSSGroupRequest {
				return nil, unexpectedMessageError(msgKexGSSGroupRequest, packet[0])
			}
			group14 := kexAlgoMap[KeyExchangeDH14SHA256].(*dhGroup)
			answer := Marshal(&kexDHGexGroupMsg{group14.p, group14.g})
			answer[0] = msgKexGSSGroup
			start, group = group14.newGSSShare, slices.Concat(packet[1:], answer[1:])
			if err := p.send(answer); err != nil {
				return nil, err
			}
			if packet, err = p.readPacket(); err != nil {
				return nil, err
			}
		}
		var init kexGSSInitMsg
		if err := Unmarshal(packet, &init); err != nil {
			return nil, err
		}
		if string(init.Token) != "hello host@here" {
			return nil, fmt.Errorf("the first token is %q", init.Token)
		}
		var hostKey []byte
		if showKey {
			hostKey = p.signer.PublicKey().Marshal()
			if err := p.send(&kexGSSHostKeyMsg{hostKey}); err != nil {
				return nil, err
			}
		}
		if err := p.send(&kexGSSContinueMsg{[]byte("who are you")}); err != nil {
			return nil, err
		}
		var second kexGSSContinueMsg
		if err := p.receive(&second); err != nil {
			return nil, err
		}
		if string(second.Token) != "ada" {
			return nil, fmt.Errorf("the second token is %q", second.Token)
		}
		half, err := start(rand.Reader)
		if err != nil {
			return nil, err
		}
		secret, err := half.agree(init.Share)
		if err != nil {
			return nil, err
		}
		h := method.hash.New()
		magics.write(h)
		h.Write(slices.Concat(wireString(hostKey), group, wireString(init.Share), wireString(half.public), secret))
		H := h.Sum(nil)
		return &kexResult{H: H, K: secret, Hash: method.hash}, p.send(&kexGSSCompleteMsg{
			Share: half.public, MIC: fakeMIC(H), HasToken: true, Rest: wireString([]byte("welcome")),
		})
	}
}

func TestEveryGSSAPIKeyExchangeSignsIn(t *testing.T) {
	require.Equal(t, "toWM5Slw5Ew8Mqkay+al2g==", gssSuffix())
	for i, method := range gssMethods {
		t.Run(method.name, func(t *testing.T) {
			showKey := i%2 == 0
			var host *peer
			address := newPeer(t, func(p *peer) {
				host = p
				p.init.KexAlgos[0], p.reply = method.name+gssSuffix(), replyGSS(method, showKey)
				if !showKey {
					p.init.ServerHostKeyAlgos = []string{hostKeyNull}
				}
			}, func(p *peer) error {
				if err := p.welcome("gssapi-keyex"); err != nil {
					return err
				}
				var request struct{ MIC []byte }
				if _, err := p.request("gssapi-keyex", &request); err != nil {
					return err
				}
				signed := wireString(p.sessionID)
				signed = append(signed, 50)
				for _, part := range []string{"me", "ssh-connection", "gssapi-keyex"} {
					signed = append(signed, wireString([]byte(part))...)
				}
				if err := checkMIC(signed, request.MIC); err != nil {
					return err
				}
				if err := p.success(); err != nil {
					return err
				}
				return p.serve()
			})
			gss := &fakeGSS{}
			config := peerConfig(GSSAPIKeyexAuthMethod())
			config.GSSAPIKeyExchange = &GSSAPIKeyExchange{Client: gss, Target: "here"}
			config.HostKeyCallback = func(string, net.Addr, PublicKey) error {
				return errors.New("GSSAPI proves the host, so nobody asks for its key")
			}
			client := dialPeer(t, address, config)
			askPeer(t, client, 1000)
			assert.Equal(t, 1, gss.deleted, "the context outlived the sign-in")
			assert.Empty(t, client.Conn.(HandshakeMetadata).HostKeySignature())
			if showKey {
				assert.Equal(t, host.signer.PublicKey().Marshal(), client.Conn.(HandshakeMetadata).HostKey().Marshal())
			} else {
				assert.Nil(t, client.Conn.(HandshakeMetadata).HostKey())
			}

			before := keysOf(client)
			_, _, err := client.SendRequest("rekey", true, nil)
			require.NoError(t, err)
			require.Eventually(t, func() bool { return keysOf(client) != before }, 10*time.Second, time.Millisecond)
			askPeer(t, client, 1000)
			assert.Equal(t, 2, gss.started)
			assert.Equal(t, 2, gss.deleted)
		})
	}
}

func TestAGSSAPIKeyExchangeCanFail(t *testing.T) {
	method := gssMethods[3]
	share := make([]byte, 32)
	share[0] = 9
	early := &kexGSSCompleteMsg{Share: share, MIC: []byte("x")}
	last := &kexGSSCompleteMsg{Share: share, MIC: []byte("x"), HasToken: true, Rest: wireString([]byte("welcome"))}
	for _, test := range []struct {
		what    string
		client  *fakeGSS
		replies []any
		err     string
	}{
		{"the host ends early", &fakeGSS{}, []any{early}, "ended the GSSAPI exchange early"},
		{"the host has an error", &fakeGSS{}, []any{&kexGSSErrorMsg{Message: "no ticket"}}, "no ticket"},
		{"the proof is wrong", &fakeGSS{}, []any{last}, "proof is wrong"},
		{"the context is weak", &fakeGSS{weak: true}, []any{last}, "lacks mutual authentication"},
		{"the first token is empty", &fakeGSS{silent: true}, nil, "no first token"},
		{"a late host key", &fakeGSS{}, []any{&kexGSSContinueMsg{[]byte("who are you")}, &kexGSSHostKeyMsg{share}}, "came late"},
		{"a token too many", &fakeGSS{}, []any{&kexGSSContinueMsg{[]byte("welcome")}, &kexGSSContinueMsg{[]byte("x")}}, "after the last one"},
		{"a last token too many", &fakeGSS{}, []any{&kexGSSContinueMsg{[]byte("welcome")}, last}, "after the last one"},
		{"a token of nonsense", &fakeGSS{}, []any{&kexGSSContinueMsg{[]byte("x")}}, "no such token"},
		{"bytes after the token", &fakeGSS{}, []any{&kexGSSCompleteMsg{Share: share, HasToken: true, Rest: []byte("xxxxx")}}, "parse error"},
		{"another message", &fakeGSS{}, []any{&serviceAcceptMsg{"x"}}, "unexpected message type"},
		{"a bad share", &fakeGSS{}, []any{&kexGSSCompleteMsg{HasToken: true, Rest: last.Rest}}, "public value is not valid"},
	} {
		t.Run(test.what, func(t *testing.T) {
			config := peerConfig()
			config.GSSAPIKeyExchange = &GSSAPIKeyExchange{
				Client: test.client, Target: "here", Algorithms: []string{method.name, "gss-unknown-"},
			}
			err := failPeer(t, config, func(p *peer) {
				p.init.KexAlgos[0] = method.name + gssSuffix()
				p.reply = func(p *peer, _ *handshakeMagics) (*kexResult, error) {
					if _, err := p.readPacket(); err != nil {
						return nil, err
					}
					for _, reply := range test.replies {
						if err := p.send(reply); err != nil {
							return nil, err
						}
					}
					return nil, errors.New("this host stops here")
				}
			}, (*peer).start)
			assert.ErrorContains(t, err, test.err)
			assert.False(t, test.client.open, "the context is still there")
		})
	}
}

func TestGSSAPINeedsItsSetting(t *testing.T) {
	keyex := func(p *peer) error { return p.welcome("gssapi-keyex") }
	err := failPeer(t, peerConfig(GSSAPIKeyexAuthMethod()), nil, keyex)
	assert.ErrorContains(t, err, "needs a GSSAPI key exchange")

	// The host takes a usual key exchange, so there is no context.
	config := peerConfig(GSSAPIKeyexAuthMethod())
	config.GSSAPIKeyExchange = &GSSAPIKeyExchange{Client: &fakeGSS{}, Target: "here"}
	assert.ErrorContains(t, failPeer(t, config, nil, keyex), "no GSSAPI key exchange to sign in with")

	// A host with no key needs GSSAPI.
	err = failPeer(t, config, func(p *peer) { p.init.ServerHostKeyAlgos = []string{hostKeyNull} }, (*peer).start)
	assert.ErrorContains(t, err, "no common algorithm for host key")

	config.GSSAPIKeyExchange = &GSSAPIKeyExchange{}
	_, _, _, err = NewClientConn(closedConn{}, "here", config)
	assert.ErrorContains(t, err, "has no Client")
	assert.True(t, bytes.HasPrefix([]byte(GSSAPIKeyExchanges()[0]), []byte("gss-")))
}
