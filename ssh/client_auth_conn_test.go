// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lostSigner is a key whose device is gone.
type lostSigner struct{ Signer }

func (lostSigner) Sign(io.Reader, []byte) (*Signature, error) {
	return nil, errors.New("the device is gone")
}

func TestAKeyThatDoesNotSignIsNotTheEnd(t *testing.T) {
	good, lost := newSigner(t), lostSigner{newSigner(t)}
	address := echoServer(t, func(c *ServerConfig) {
		c.PublicKeyCallback = func(ConnMetadata, PublicKey) (*Permissions, error) { return nil, nil }
	})
	echo(t, dialPeer(t, address, peerConfig(PublicKeys(lost, good))), 1000)

	_, err := Dial("tcp", address, peerConfig(PublicKeys(lost)))
	assert.ErrorContains(t, err, "the device is gone")
}

func TestTheWaitForTheServerIsAnnounced(t *testing.T) {
	var calls []bool
	config := peerConfig(KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
		assert.False(t, calls[len(calls)-1], "the question came during a wait")
		return make([]string, len(questions)), nil
	}))
	config.AuthWaitCallback = func(waiting bool) { calls = append(calls, waiting) }
	address := echoServer(t, func(c *ServerConfig) {
		c.KeyboardInteractiveCallback = func(_ ConnMetadata, ask KeyboardInteractiveChallenge) (*Permissions, error) {
			_, err := ask("", "", []string{"Code: "}, []bool{true})
			return nil, err
		}
	})
	dialPeer(t, address, config)
	require.NotEmpty(t, calls)
	for i, waiting := range calls {
		assert.Equal(t, i%2 == 0, waiting, "call %d", i)
	}
	assert.False(t, calls[len(calls)-1], "the last wait did not end")
}

func TestOpenSSH74TakesMoreThanItLists(t *testing.T) {
	rsaKey, edKey := testSigners["rsa"].PublicKey(), testSigners["ed25519"].PublicKey()
	const listed = "ssh-ed25519,ssh-rsa"
	const fixed = KeyAlgoRSASHA256 + "," + KeyAlgoRSASHA512
	for _, test := range []struct {
		version string
		compat  bool
		key     PublicKey
		want    string
	}{
		{"SSH-2.0-OpenSSH_7.4", true, rsaKey, fixed},
		{"SSH-2.0-OpenSSH_7.4p1 Debian-10", true, rsaKey, fixed},
		{"SSH-2.0-OpenSSH_7.4", true, edKey, listed},
		{"SSH-2.0-OpenSSH_7.4", false, rsaKey, listed},
		{"SSH-2.0-OpenSSH_7.5", true, rsaKey, listed},
	} {
		config := peerConfig()
		config.OpenSSHCompat = test.compat
		conn := &authConn{conn: &connection{sshConn: sshConn{serverVersion: []byte(test.version)}}, config: config}
		extensions := map[string][]byte{"server-sig-algs": []byte(listed)}
		assert.Equal(t, test.want, string(compatExtensions(conn, test.key, extensions)["server-sig-algs"]), test.version)
		assert.Equal(t, listed, string(extensions["server-sig-algs"]), "the extensions themselves changed")
		assert.Empty(t, compatExtensions(conn, test.key, nil))
	}
}

func TestAHostBoundSignatureNamesTheHostKey(t *testing.T) {
	signer := newSigner(t)
	serve := func(p *peer) error {
		if err := p.welcome("publickey"); err != nil {
			return err
		}
		var query publickeyAuthMsg
		if err := p.receive(&query); err != nil {
			return err
		}
		if err := p.send(&userAuthPubKeyOkMsg{Algo: query.Algoname, PubKey: query.PubKey}); err != nil {
			return err
		}
		var request struct {
			HasSig                 bool
			Algo                   string
			PubKey, HostKey, Proof []byte
		}
		msg, err := p.request("publickey-hostbound-v00@openssh.com", &request)
		if err != nil {
			return err
		}
		if string(request.HostKey) != string(p.signer.PublicKey().Marshal()) {
			return errors.New("the signature names another host key")
		}
		signed := buildDataSignedForAuth(p.sessionID, msg, request.Algo, request.PubKey)
		signature := new(Signature)
		if err := Unmarshal(request.Proof, signature); err != nil {
			return err
		}
		if err := signer.PublicKey().Verify(append(signed, wireString(request.HostKey)...), signature); err != nil {
			return err
		}
		if err := p.success(); err != nil {
			return err
		}
		return p.serve()
	}
	config := peerConfig(PublicKeys(signer))
	config.PublicKeyBinding = HostBoundAlways
	askPeer(t, dialPeer(t, newPeer(t, nil, serve), config), 1000)
}
