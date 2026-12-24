// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package ssh

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompositeKeysOfOpenSSH(t *testing.T) {
	for _, test := range []struct{ name, algo, certAlgo string }{
		{"mldsa44_ed25519", KeyAlgoMLDSA44Ed25519, CertAlgoMLDSA44Ed25519},
		{"mldsa87_p384", KeyAlgoMLDSA87P384, CertAlgoMLDSA87P384},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkOpenSSHKey(t, test.name, test.algo, test.certAlgo)

			public := opensshPublicKey(t, test.name+".pub")
			key, err := ParseRawPrivateKey(opensshFile(t, test.name))
			require.NoError(t, err)
			require.IsType(t, &CompositePrivateKey{}, key)
			signer, err := NewSignerFromKey(key)
			require.NoError(t, err)
			assert.Equal(t, public.Marshal(), signer.PublicKey().Marshal())

			block, err := MarshalPrivateKey(key, "a comment")
			require.NoError(t, err)
			again, err := parseOpenSSHPrivateKey(block.Bytes, unencryptedOpenSSHKey)
			require.NoError(t, err)
			assert.True(t, key.(*CompositePrivateKey).Equal(again))
		})
	}
	checkOpenSSHCert(t, opensshPublicKey(t, "by_mldsa87-cert.pub").(*Certificate), "mldsa87_p384.pub")

	_, err := ParseRawPrivateKey(opensshFile(t, "mldsa87_p384_locked"))
	var locked *PassphraseMissingError
	require.ErrorAs(t, err, &locked)
	public := opensshPublicKey(t, "mldsa87_p384.pub")
	assert.Equal(t, public.Marshal(), locked.PublicKey.Marshal())
	signer, err := ParsePrivateKeyWithPassphrase(opensshFile(t, "mldsa87_p384_locked"), []byte("passphrase"))
	require.NoError(t, err)
	assert.Equal(t, public.Marshal(), signer.PublicKey().Marshal())
}

func TestMLDSA87P384SignsIn(t *testing.T) {
	newKey := func() Signer {
		key, err := GenerateCompositeKey(KeyAlgoMLDSA87P384)
		require.NoError(t, err)
		signer, err := NewSignerFromKey(key)
		require.NoError(t, err)
		return signer
	}
	host, user, ca := newKey(), newKey(), newKey()
	cert := &Certificate{Key: user.PublicKey(), CertType: UserCert, ValidPrincipals: []string{"me"}, ValidBefore: CertTimeInfinity}
	require.NoError(t, cert.SignCert(rand.Reader, ca))
	certified, err := NewCertSigner(cert, user)
	require.NoError(t, err)

	address := echoServer(t, func(c *ServerConfig) {
		*c = ServerConfig{PublicKeyAuthAlgorithms: []string{KeyAlgoMLDSA87P384}}
		c.AddHostKey(host)
		checker := CertChecker{
			IsUserAuthority: func(key PublicKey) bool { return bytes.Equal(key.Marshal(), ca.PublicKey().Marshal()) },
			UserKeyFallback: func(_ ConnMetadata, key PublicKey) (*Permissions, error) {
				if !bytes.Equal(key.Marshal(), user.PublicKey().Marshal()) {
					return nil, errors.New("unknown key")
				}
				return nil, nil
			},
		}
		c.PublicKeyCallback = checker.Authenticate
	})
	for _, signer := range []Signer{user, certified} {
		config := peerConfig(PublicKeys(signer))
		config.HostKeyAlgorithms = []string{KeyAlgoMLDSA87P384}
		config.HostKeyCallback = FixedHostKey(host.PublicKey())
		echo(t, dialPeer(t, address, config), 1000)
	}
	_, err = Dial("tcp", address, peerConfig(PublicKeys(user)))
	assert.ErrorContains(t, err, "no common algorithm for host key")
}

func TestABadMLDSA87P384KeyIsAnError(t *testing.T) {
	key, err := GenerateCompositeKey(KeyAlgoMLDSA87P384)
	require.NoError(t, err)
	private, public := key.Bytes(), key.publicKey().bytes()
	seed, point := private[:mldsa.PrivateKeySize], public[:mldsa.MLDSA87().PublicKeySize()]
	mpint := func(b ...byte) []byte { return append(bytes.Clone(seed), wireString(b)...) }
	for what, bad := range map[string][]byte{
		"nothing": nil, "only the seed": seed, "a byte too many": append(bytes.Clone(private), 0),
		"zero": mpint(), "a negative scalar": mpint(0xff), "a scalar above the order": mpint(append([]byte{0}, bytes.Repeat([]byte{0xff}, 48)...)...),
	} {
		_, err := NewCompositePrivateKey(KeyAlgoMLDSA87P384, bad)
		assert.Error(t, err, what)
	}
	for what, bad := range map[string][]byte{
		"nothing": nil, "no point": point, "a byte too many": append(bytes.Clone(public), 0),
		"a point off the curve": append(bytes.Clone(public[:len(public)-1]), public[len(public)-1]^1),
	} {
		_, err := newCompositePublicKey(KeyAlgoMLDSA87P384, bad)
		assert.Error(t, err, what)
	}

	sig, err := key.Sign(nil, []byte("data"), nil)
	require.NoError(t, err)
	require.NoError(t, key.publicKey().verify([]byte("data"), nil, sig))
	n := mldsa.MLDSA87().SignatureSize()
	for what, bad := range map[string][]byte{
		"nothing": nil, "only ML-DSA": sig[:n], "a byte too many": append(bytes.Clone(sig), 0),
		"another ML-DSA signature": append([]byte{sig[0] ^ 1}, sig[1:]...),
	} {
		assert.Error(t, key.publicKey().verify([]byte("data"), nil, bad), what)
	}
}
