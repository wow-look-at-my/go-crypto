// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package agent

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestTheServerOpensEitherKindOfChannel(t *testing.T) {
	a, b, err := netPipe()
	require.NoError(t, err)
	defer a.Close()
	defer b.Close()
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(testSigners["ed25519"])
	incoming := make(chan *ssh.ServerConn, 1)
	go func() {
		conn, _, _, err := ssh.NewServerConn(a, config)
		assert.NoError(t, err)
		incoming <- conn
	}()
	conn, channels, requests, err := ssh.NewClientConn(b, "", &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	require.NoError(t, err)
	client := ssh.NewClient(conn, channels, requests)
	defer client.Close()
	keyring := NewKeyring()
	require.NoError(t, keyring.Add(AddedKey{PrivateKey: testPrivateKeys["ed25519"]}))
	require.NoError(t, ForwardToAgent(client, keyring))
	assert.ErrorContains(t, ForwardToAgent(client, keyring), "already have handler")

	server := <-incoming
	require.NotNil(t, server)
	for _, name := range []string{"auth-agent@openssh.com", "agent-connect"} {
		channel, requests, err := server.OpenChannel(name, nil)
		require.NoError(t, err, name)
		go ssh.DiscardRequests(requests)
		keys, err := NewClient(channel).List()
		require.NoError(t, err, name)
		assert.Len(t, keys, 1, name)
		channel.Close()
	}
}

// browserAgent has a security key that signs for a web page.
type browserAgent struct {
	Agent
	key       ssh.PublicKey
	signature *ssh.Signature
}

func (b *browserAgent) List() ([]*Key, error) {
	return []*Key{{Format: b.key.Type(), Blob: b.key.Marshal()}}, nil
}

func (b *browserAgent) Sign(ssh.PublicKey, []byte) (*ssh.Signature, error) { return b.signature, nil }

func TestASignatureOfABrowserPassesThroughTheAgent(t *testing.T) {
	want := &ssh.Signature{Format: ssh.KeyAlgoWebAuthnSKECDSA256, Blob: []byte("blob"), Rest: []byte("the browser's part")}
	client, cleanup := startAgent(t, &browserAgent{NewKeyring(), testPublicKeys["ecdsa"], want})
	defer cleanup()
	signers, err := client.Signers()
	require.NoError(t, err)
	require.Len(t, signers, 1)
	got, err := signers[0].Sign(nil, []byte("data"))
	require.NoError(t, err)
	assert.Equal(t, want, got)
}
