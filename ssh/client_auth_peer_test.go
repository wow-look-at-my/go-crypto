// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAHostCanWantANewPassword(t *testing.T) {
	address := newPeer(t, nil, func(p *peer) error {
		if err := p.welcome("password"); err != nil {
			return err
		}
		var first struct {
			Change   bool
			Password string
		}
		if _, err := p.request("password", &first); err != nil {
			return err
		}
		if first.Change || first.Password != "old" {
			return fmt.Errorf("the first request is %+v", first)
		}
		for i, want := range []string{"weak", "strong"} {
			if err := p.send(&passwordChangeMsg{fmt.Sprintf("round %d", i), "en"}); err != nil {
				return err
			}
			var change struct {
				Change   bool
				Old, New string
			}
			if _, err := p.request("password", &change); err != nil {
				return err
			}
			if !change.Change || change.Old != "old" || change.New != want {
				return fmt.Errorf("request %d is %+v", i, change)
			}
		}
		if err := p.success(); err != nil {
			return err
		}
		return p.serve()
	})
	config := peerConfig(Password("old"))
	var prompts []string
	config.PasswordChangeCallback = func(prompt, language string) (string, string, error) {
		assert.Equal(t, "en", language)
		prompts = append(prompts, prompt)
		return "old", []string{"weak", "strong"}[len(prompts)-1], nil
	}
	ask(t, dialPeer(t, address, config), 1000)
	assert.Equal(t, []string{"round 0", "round 1"}, prompts)
}

func TestANewPasswordNeedsAnAnswer(t *testing.T) {
	serve := func(p *peer) error {
		if err := p.welcome("password"); err != nil {
			return err
		}
		if _, err := p.request("password", nil); err != nil {
			return err
		}
		return p.send(&passwordChangeMsg{"change it", ""})
	}
	config := peerConfig(Password("old"))
	assert.ErrorContains(t, failPeer(t, config, nil, serve), "the host wants a new password")
	config.PasswordChangeCallback = func(string, string) (string, string, error) { return "", "", errors.New("not today") }
	assert.ErrorContains(t, failPeer(t, config, nil, serve), "not today")
	config.Auth = []AuthMethod{PasswordCallback(func() (string, error) { return "", errors.New("no password") })}
	assert.ErrorContains(t, failPeer(t, config, nil, func(p *peer) error { return p.welcome("password") }), "no password")
}

func TestQuestionsNameTheDevices(t *testing.T) {
	address := newPeer(t, nil, func(p *peer) error {
		if err := p.welcome("keyboard-interactive"); err != nil {
			return err
		}
		var first struct{ Language, Submethods string }
		if _, err := p.request("keyboard-interactive", &first); err != nil {
			return err
		}
		if first.Submethods != "pam,bsdauth" {
			return fmt.Errorf("the devices are %q", first.Submethods)
		}
		prompts := append(append(wireString([]byte("Name: ")), 1), append(wireString([]byte("Code: ")), 0)...)
		if err := p.send(&userAuthInfoRequestMsg{Name: "sign in", Instruction: "answer", NumPrompts: 2, Prompts: prompts}); err != nil {
			return err
		}
		var answers struct {
			Count     uint32 `sshtype:"61"`
			Name, Pin string
		}
		if err := p.receive(&answers); err != nil {
			return err
		}
		if answers.Count != 2 || answers.Name != "ada" || answers.Pin != "1234" {
			return fmt.Errorf("the answers are %+v", answers)
		}
		if err := p.success(); err != nil {
			return err
		}
		return p.serve()
	})
	client := dialPeer(t, address, peerConfig(KeyboardInteractiveDevices(
		func(name, instruction string, questions []string, echos []bool) ([]string, error) {
			assert.Equal(t, []string{"sign in", "answer"}, []string{name, instruction})
			assert.Equal(t, []string{"Name: ", "Code: "}, questions)
			assert.Equal(t, []bool{true, false}, echos)
			return []string{"ada", "1234"}, nil
		}, "pam,bsdauth")))
	ask(t, client, 1000)
}

func TestBadQuestionsAreAnError(t *testing.T) {
	answer := KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return []string{"one"}, nil })
	for _, test := range []struct {
		reply any
		err   string
	}{
		{&userAuthInfoRequestMsg{NumPrompts: 1 << 31, Prompts: wireString([]byte("Name: "))}, "prompt format error"},
		{&userAuthInfoRequestMsg{Prompts: []byte("more")}, "extra data"},
		{&userAuthInfoRequestMsg{}, "incorrect number of answers"},
		{struct {
			B byte `sshtype:"60"`
		}{1}, "unmarshal error"},
		{&serviceAcceptMsg{"x"}, "unexpected message type"},
		{&userAuthFailureMsg{Methods: []string{"none"}}, "unexpected message type"},
	} {
		err := failPeer(t, peerConfig(answer), nil, func(p *peer) error {
			if err := p.welcome("keyboard-interactive"); err != nil {
				return err
			}
			if _, err := p.request("keyboard-interactive", nil); err != nil {
				return err
			}
			return p.send(test.reply)
		})
		assert.ErrorContains(t, err, test.err)
	}
}

func TestAMachineVouchesForItsUser(t *testing.T) {
	unknown, machine := newSigner(t), newSigner(t)
	address := newPeer(t, nil, func(p *peer) error {
		if err := p.welcome("hostbased", "password"); err != nil {
			return err
		}
		for _, signer := range []Signer{unknown, machine} {
			var request struct {
				Algorithm              string
				PublicKey              []byte
				ClientHost, ClientUser string
				Signature              []byte
			}
			if _, err := p.request("hostbased", &request); err != nil {
				return err
			}
			if request.Algorithm != KeyAlgoED25519 || !bytes.Equal(request.PublicKey, signer.PublicKey().Marshal()) {
				return fmt.Errorf("the request is %+v", request)
			}
			// This is the data of the RFC, written out.
			signed := wireString(p.sessionID)
			signed = append(signed, 50)
			for _, part := range []string{
				"me", "ssh-connection", "hostbased", request.Algorithm, string(request.PublicKey), "here.example.", "ada",
			} {
				signed = append(signed, wireString([]byte(part))...)
			}
			sig := new(Signature)
			if err := Unmarshal(request.Signature, sig); err != nil {
				return err
			}
			if err := signer.PublicKey().Verify(signed, sig); err != nil {
				return err
			}
			if signer == unknown {
				if err := p.send(&userAuthFailureMsg{Methods: []string{"hostbased"}}); err != nil {
					return err
				}
			}
		}
		if err := p.success(); err != nil {
			return err
		}
		return p.serve()
	})
	key := func(signer Signer) HostbasedKey {
		return HostbasedKey{
			Algorithm: KeyAlgoED25519, PublicKey: signer.PublicKey(), ClientHost: "here.example.", ClientUser: "ada",
			Sign: func(data []byte) (*Signature, error) { return signer.Sign(rand.Reader, data) },
		}
	}
	client := dialPeer(t, address, peerConfig(HostbasedCallback(func() ([]HostbasedKey, error) {
		return []HostbasedKey{key(unknown), key(machine)}, nil
	})))
	ask(t, client, 1000)

	broken := key(machine)
	broken.Sign = func([]byte) (*Signature, error) { return nil, errors.New("ssh-keysign is not here") }
	for _, test := range []struct {
		keys []HostbasedKey
		err  error
		want string
	}{
		{nil, errors.New("no keys to read"), "no keys to read"},
		{[]HostbasedKey{broken}, nil, "ssh-keysign is not here"},
		{nil, nil, "unable to authenticate"},
	} {
		config := peerConfig(HostbasedCallback(func() ([]HostbasedKey, error) { return test.keys, test.err }))
		err := failPeer(t, config, nil, func(p *peer) error { return p.welcome("hostbased") })
		assert.ErrorContains(t, err, test.want)
	}
}

func TestACallerCanWriteAWayToSignIn(t *testing.T) {
	address := cryptoServer(t, func(c *ServerConfig) {
		c.MaxAuthTries = 20
		c.PasswordCallback = func(_ ConnMetadata, password []byte) (*Permissions, error) {
			if string(password) != "open" {
				return nil, errors.New("no")
			}
			return nil, nil
		}
	})
	request := func(x AuthExchange, password string) error {
		return x.WritePacket(append(Marshal(struct {
			User            string `sshtype:"50"`
			Service, Method string
			Change          bool
			Password        string
		}{x.Metadata().User(), "ssh-connection", "password", false, password})))
	}
	passwords := []string{"wrong", "open"}

	// This reads the answers itself.
	client := dialPeer(t, address, peerConfig(CustomAuth("password", func(x AuthExchange) error {
		assert.NotEmpty(t, x.Metadata().SessionID())
		assert.Error(t, x.WritePacket(nil))
		assert.Error(t, x.WritePacket([]byte{msgChannelOpen}))
		for i, password := range passwords {
			if err := request(x, password); err != nil {
				return err
			}
			packet, err := x.ReadPacket()
			if err != nil {
				return err
			}
			assert.Equal(t, []byte{msgUserAuthFailure, msgUserAuthSuccess}[i], packet[0])
		}
		// Nothing after the success is of the sign-in.
		_, err := x.ReadPacket()
		assert.ErrorIs(t, err, io.EOF)
		assert.ErrorIs(t, request(x, "again"), io.EOF)
		return errors.New("this comes too late to count")
	})))
	echo(t, client, 1000)

	// This leaves the answer to the package, which tries again after a failure.
	tries := 0
	client = dialPeer(t, address, peerConfig(RetryableAuthMethod(CustomAuth("password", func(x AuthExchange) error {
		tries++
		return request(x, passwords[tries-1])
	}), 2)))
	echo(t, client, 1000)

	_, err := Dial("tcp", address, peerConfig(CustomAuth("password", func(AuthExchange) error {
		return errors.New("changed my mind")
	})))
	assert.ErrorContains(t, err, "changed my mind")
}

func TestTheHostSaysHowManyWaysItWants(t *testing.T) {
	signer := newSigner(t)
	var banners []string
	address := cryptoServer(t, func(c *ServerConfig) {
		c.BannerCallback = func(ConnMetadata) string { return "welcome\n" }
		c.PublicKeyCallback = func(ConnMetadata, PublicKey) (*Permissions, error) {
			return nil, &PartialSuccessError{Next: ServerAuthCallbacks{
				KeyboardInteractiveCallback: func(_ ConnMetadata, ask KeyboardInteractiveChallenge) (*Permissions, error) {
					answers, err := ask("", "", []string{"Code: "}, []bool{true})
					if err != nil || answers[0] != "1234" {
						return nil, errors.New("wrong code")
					}
					return nil, nil
				},
			}}
		}
	})
	config := peerConfig()
	config.BannerCallback = func(message string) error {
		banners = append(banners, message)
		return nil
	}
	code := "1111"
	challenge := RetryableAuthMethod(KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
		if len(questions) == 0 {
			return nil, nil
		}
		defer func() { code = "1234" }()
		return []string{code}, nil
	}), 0)
	var last *ClientAuthContext
	config.AuthCallback = func(now *ClientAuthContext) (AuthMethod, error) {
		last = now
		if len(now.PartialSuccessMethods) == 0 {
			return PublicKeys(signer), nil
		}
		return challenge, nil
	}
	echo(t, dialPeer(t, address, config), 1000)
	assert.Equal(t, []string{"welcome\n"}, banners)
	assert.Equal(t, []string{"publickey"}, last.PartialSuccessMethods)
	assert.Equal(t, []string{"keyboard-interactive"}, last.AllowedMethods)

	config.AuthCallback = func(*ClientAuthContext) (AuthMethod, error) { return nil, errors.New("give up") }
	_, err := Dial("tcp", address, config)
	assert.ErrorContains(t, err, "give up")
	config.AuthCallback = nil
	config.BannerCallback = func(string) error { return errors.New("bad banner") }
	_, err = Dial("tcp", address, config)
	assert.ErrorContains(t, err, "bad banner")
}

func TestKeysOfEveryKindSignIn(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaSigner, err := NewSignerFromKey(rsaKey)
	require.NoError(t, err)
	ecdsaSigner, err := NewSignerFromKey(ecdsaKey)
	require.NoError(t, err)
	authority := newSigner(t)
	certify := func(signer Signer) Signer {
		cert := &Certificate{Key: signer.PublicKey(), CertType: UserCert, ValidPrincipals: []string{"me"}, ValidBefore: CertTimeInfinity}
		require.NoError(t, cert.SignCert(rand.Reader, authority))
		out, err := NewCertSigner(cert, signer)
		require.NoError(t, err)
		return out
	}
	limited, err := NewSignerWithAlgorithms(rsaSigner.(AlgorithmSigner), []string{KeyAlgoRSASHA512})
	require.NoError(t, err)

	for _, test := range []struct {
		signer Signer
		host   []string
		want   string
	}{
		{rsaSigner, []string{KeyAlgoRSASHA256, KeyAlgoRSASHA512}, KeyAlgoRSASHA256},
		{limited, []string{KeyAlgoRSASHA256, KeyAlgoRSASHA512}, KeyAlgoRSASHA512},
		{limited, []string{KeyAlgoRSASHA256}, ""},
		{plainSigner{ecdsaSigner}, []string{KeyAlgoECDSA256}, KeyAlgoECDSA256},
		{certify(ecdsaSigner), []string{KeyAlgoECDSA256}, CertAlgoECDSA256v01},
		{certify(rsaSigner), []string{KeyAlgoRSASHA512}, CertAlgoRSASHA512v01},
		// The host lists nothing that the key has. The key's own algorithm is the last try.
		{rsaSigner, []string{KeyAlgoED25519}, KeyAlgoRSA},
	} {
		_, algo, err := pickSignatureAlgorithm(test.signer, map[string][]byte{
			extServerSigAlgs: []byte(strings.Join(test.host, ",")),
		})
		if test.want == "" {
			assert.ErrorContains(t, err, "no common public key signature algorithm")
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, test.want, algo)

		address := cryptoServer(t, func(c *ServerConfig) {
			c.PublicKeyAuthAlgorithms = append(test.host, underlyingAlgo(test.want))
			c.PublicKeyCallback = func(ConnMetadata, PublicKey) (*Permissions, error) { return nil, nil }
		})
		echo(t, dialPeer(t, address, peerConfig(PublicKeys(test.signer))), 1000)
	}

	// A plain signer refuses every other algorithm.
	_, err = defaultSigner{ecdsaSigner}.SignWithAlgorithm(rand.Reader, nil, KeyAlgoRSA)
	assert.Error(t, err)
}

// plainSigner hides the algorithms of a signer.
type plainSigner struct{ Signer }
