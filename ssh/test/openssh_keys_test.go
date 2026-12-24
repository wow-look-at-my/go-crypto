// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	text, err := os.ReadFile(path)
	require.NoError(t, err)
	return text
}

// makeKey has the installed ssh-keygen make a key of a type.
func makeKey(t *testing.T, path, keyType string) ssh.Signer {
	t.Helper()
	out, err := exec.Command("ssh-keygen", "-q", "-t", keyType, "-N", "", "-f", path).CombinedOutput()
	require.NoError(t, err, "%s", out)
	signer, err := ssh.ParsePrivateKey(readFile(t, path))
	require.NoError(t, err)
	return signer
}

// draftKey is the name that ssh-mldsa44-ed25519 has in OpenSSH 10.4 and 10.5. No other release knows it.
const draftKey = "ssh-mldsa44-ed25519@openssh.com"

func TestEveryKeyOfTheInstalledSSHWorks(t *testing.T) {
	for _, name := range installed(t, "key-plain") {
		if name == ssh.InsecureKeyAlgoDSA || name == draftKey || strings.HasPrefix(name, "sk-") {
			continue
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			host, user := makeKey(t, filepath.Join(dir, "host"), name), makeKey(t, filepath.Join(dir, "user"), name)
			require.Equal(t, name, host.PublicKey().Type())
			ca := makeKey(t, filepath.Join(dir, "ca"), name)
			keys := filepath.Join(dir, "keys")
			writeFile(keys, append(ssh.MarshalAuthorizedKey(user.PublicKey()),
				append([]byte("cert-authority "), ssh.MarshalAuthorizedKey(ca.PublicKey())...)...))
			s := newServerWith(t, "HostKey "+filepath.Join(dir, "host"), "AuthorizedKeysFile "+keys,
				"HostKeyAlgorithms +"+name, "PubkeyAcceptedAlgorithms +"+name)

			// The other key is known through its certificate only.
			other := makeKey(t, filepath.Join(dir, "other"), name)
			cert := &ssh.Certificate{
				Key: other.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{username()}, ValidBefore: ssh.CertTimeInfinity,
			}
			require.NoError(t, cert.SignCert(rand.Reader, ca))
			certified, err := ssh.NewCertSigner(cert, other)
			require.NoError(t, err)

			for _, signer := range []ssh.Signer{user, certified} {
				config := clientConfig()
				config.HostKeyAlgorithms = []string{name}
				config.HostKeyCallback = ssh.FixedHostKey(host.PublicKey())
				config.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
				client := dialServer(t, s, config)
				assert.Equal(t, name, algorithmsOf(client).HostKey)
				echo(t, client, 1000)
			}
			_, err = s.TryDial(&ssh.ClientConfig{
				User: username(), HostKeyCallback: ssh.InsecureIgnoreHostKey(), Auth: []ssh.AuthMethod{ssh.PublicKeys(other)},
			})
			assert.ErrorContains(t, err, "unable to authenticate")
		})
	}
}

// browserKey is a security key that signs for a web page.
type browserKey struct {
	key         *ecdsa.PrivateKey
	name, curve string
}

func (b *browserKey) PublicKey() ssh.PublicKey {
	point, err := b.key.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	key, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name, Curve string
		Point       []byte
		Application string
	}{b.name, b.curve, point, "example.com"}))
	if err != nil {
		panic(err)
	}
	return key
}

func (b *browserKey) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	const origin = "https://example.com"
	client := `{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(data) +
		`","origin":"` + origin + `","crossOrigin":false}`
	app, hash := sha256.Sum256([]byte("example.com")), sha256.Sum256([]byte(client))
	signed := append(binary.BigEndian.AppendUint32(append(app[:], 1), 7), hash[:]...)
	digest := sha256.Sum256(signed)
	sum := digest[:]
	if b.key.Curve == elliptic.P384() {
		digest := sha512.Sum384(signed)
		sum = digest[:]
	}
	r, s, err := ecdsa.Sign(rand.Reader, b.key, sum)
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{
		Format: "webauthn-" + b.name,
		Blob:   ssh.Marshal(struct{ R, S *big.Int }{r, s}),
		Rest: ssh.Marshal(struct {
			Flags              byte
			Counter            uint32
			Origin, ClientData string
			Extensions         []byte
		}{1, 7, origin, client, nil}),
	}, nil
}

func TestASignatureOfABrowserSignsIn(t *testing.T) {
	names := installed(t, "key-plain")
	for curve, name := range map[elliptic.Curve]string{
		elliptic.P256(): ssh.KeyAlgoSKECDSA256, elliptic.P384(): ssh.KeyAlgoSKECDSA384,
	} {
		if !slices.Contains(names, name) {
			continue
		}
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		browser := &browserKey{key, name, strings.TrimSuffix(strings.TrimPrefix(name, "sk-ecdsa-sha2-"), "@openssh.com")}
		keys := filepath.Join(t.TempDir(), "keys")
		writeFile(keys, ssh.MarshalAuthorizedKey(browser.PublicKey()))
		config := clientConfig()
		config.Auth = []ssh.AuthMethod{ssh.PublicKeys(browser)}
		echo(t, dialServer(t, newServerWith(t, "AuthorizedKeysFile "+keys), config), 1000)
	}
}

func TestTheAgentIsForwarded(t *testing.T) {
	for _, compat := range []bool{false, true} {
		s := newServer(t)
		config := clientConfig()
		config.OpenSSHCompat = compat
		client := dialServer(t, s, config)
		request := client.AgentForwardRequest()
		if !compat {
			assert.Equal(t, "auth-agent-req@openssh.com", request)
		} else if slices.Contains(installed(t, "key-plain"), ssh.KeyAlgoMLDSA87P384) {
			// An OpenSSH with this key has the names of RFC 9987 too.
			assert.Equal(t, "agent-req", request)
		}

		keyring := agent.NewKeyring()
		require.NoError(t, keyring.Add(agent.AddedKey{PrivateKey: testPrivateKeys["ed25519"], Comment: "forwarded"}))
		require.NoError(t, agent.ForwardToAgent(client, keyring))
		session, err := client.NewSession()
		require.NoError(t, err)
		require.NoError(t, agent.RequestAgentForwarding(session))
		out, err := session.CombinedOutput("ssh-add -L")
		require.NoError(t, err, "%s", out)
		assert.Contains(t, string(out), "forwarded")
		assert.Contains(t, s.log.String(), "req "+request)
	}
}
