// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package agent

import (
	"crypto/rand"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestMLDSA87P384Keys(t *testing.T) {
	key, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA87P384)
	require.NoError(t, err)
	certKey, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA87P384)
	require.NoError(t, err)
	testMLDSAKeys(t, key, certKey, ssh.KeyAlgoMLDSA87P384, ssh.CertAlgoMLDSA87P384, ssh.KeyAlgoMLDSA44Ed25519, true)

	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	cert := &ssh.Certificate{
		Key: signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"gopher1"}, ValidBefore: ssh.CertTimeInfinity,
	}
	require.NoError(t, cert.SignCert(rand.Reader, testSigners["ed25519"]))
	testKeyringAgent(t, key, nil, 0)
	testKeyringAgent(t, key, cert, 0)

	bin, err := exec.LookPath("ssh-agent")
	if err != nil {
		t.Skip("could not find ssh-agent")
	}
	out, err := exec.Command(filepath.Join(filepath.Dir(bin), "ssh"), "-Q", "key").Output()
	if err != nil || !slices.Contains(strings.Fields(string(out)), ssh.KeyAlgoMLDSA87P384) {
		t.Skipf("%s has no %s", bin, ssh.KeyAlgoMLDSA87P384)
	}
	testOpenSSHAgent(t, key, nil, 0)
	testOpenSSHAgent(t, key, cert, 0)
}
