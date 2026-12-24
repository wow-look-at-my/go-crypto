// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package test

import (
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestEveryKeySignsInFromTheAgent(t *testing.T) {
	for _, name := range installed(t, "key-plain") {
		if name == ssh.InsecureKeyAlgoDSA || name == draftKey || strings.HasPrefix(name, "sk-") {
			continue
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "user")
			user := makeKey(t, path, name)
			raw, err := ssh.ParseRawPrivateKey(readFile(t, path))
			require.NoError(t, err)
			ring := agent.NewKeyring()
			require.NoError(t, ring.Add(agent.AddedKey{PrivateKey: raw}))
			here, there := net.Pipe()
			defer here.Close()
			go agent.ServeAgent(ring, there)
			client := agent.NewClient(here)

			keys := path + ".keys"
			writeFile(keys, ssh.MarshalAuthorizedKey(user.PublicKey()))
			for _, compat := range []bool{false, true} {
				config := clientConfig()
				config.OpenSSHCompat = compat
				config.Auth = []ssh.AuthMethod{ssh.PublicKeysCallback(client.Signers)}
				echo(t, dialServer(t, newServerWith(t, "AuthorizedKeysFile "+keys), config), 1000)
			}
		})
	}
}
