// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func opensshFile(t *testing.T, name string) []byte {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("testdata", "openssh", name))
	require.NoError(t, err)
	return text
}

func opensshPublicKey(t *testing.T, name string) PublicKey {
	t.Helper()
	key, _, _, _, err := ParseAuthorizedKey(opensshFile(t, name))
	require.NoError(t, err)
	return key
}

// sshsigData is what a signature of "ssh-keygen -Y sign" covers, see PROTOCOL.sshsig.
func sshsigData(namespace string, message []byte) []byte {
	hash := sha512.Sum512(message)
	return append([]byte("SSHSIG"), Marshal(struct {
		Namespace, Reserved, HashAlgorithm string
		Hash                               []byte
	}{namespace, "", "sha512", hash[:]})...)
}

// sshsigSignature takes the signature out of a file of "ssh-keygen -Y sign".
func sshsigSignature(t *testing.T, name string, key PublicKey, namespace string) *Signature {
	t.Helper()
	block, _ := pem.Decode(opensshFile(t, name))
	require.NotNil(t, block)
	blob, ok := bytes.CutPrefix(block.Bytes, []byte("SSHSIG"))
	require.True(t, ok)
	var w struct {
		Version                            uint32
		PublicKey                          []byte
		Namespace, Reserved, HashAlgorithm string
		Signature                          []byte
	}
	require.NoError(t, Unmarshal(blob, &w))
	require.Equal(t, key.Marshal(), w.PublicKey)
	require.Equal(t, namespace, w.Namespace)
	require.Equal(t, "sha512", w.HashAlgorithm)
	sig := new(Signature)
	require.NoError(t, Unmarshal(w.Signature, sig))
	return sig
}

func checkOpenSSHKey(t *testing.T, name, algo, certAlgo string) {
	t.Helper()
	key := opensshPublicKey(t, name+".pub")
	assert.Equal(t, algo, key.Type())
	text := strings.Fields(string(opensshFile(t, name+".pub")))
	assert.Equal(t, text[:2], strings.Fields(string(MarshalAuthorizedKey(key))))
	assert.Equal(t, strings.Fields(string(opensshFile(t, name+".fingerprint")))[1], FingerprintSHA256(key))

	data := sshsigData("test", opensshFile(t, "message"))
	sig := sshsigSignature(t, name+".sig", key, "test")
	assert.Equal(t, algo, sig.Format)
	assert.NoError(t, key.Verify(data, sig))
	assert.Error(t, key.Verify(append(data, 0), sig))
	sig.Blob[len(sig.Blob)-1] ^= 1
	assert.Error(t, key.Verify(data, sig))

	cert, ok := opensshPublicKey(t, name+"-cert.pub").(*Certificate)
	require.True(t, ok)
	assert.Equal(t, certAlgo, cert.Type())
	assert.Equal(t, key.Marshal(), cert.Key.Marshal())
	checkOpenSSHCert(t, cert, "ca.pub")
}

func checkOpenSSHCert(t *testing.T, cert *Certificate, authority string) {
	t.Helper()
	ca := opensshPublicKey(t, authority)
	checker := CertChecker{IsUserAuthority: func(key PublicKey) bool { return bytes.Equal(key.Marshal(), ca.Marshal()) }}
	assert.NoError(t, checker.CheckCert("me", cert))
	assert.Error(t, checker.CheckCert("you", cert))
}

func TestSecurityKeysOfOpenSSH(t *testing.T) {
	checkOpenSSHKey(t, "ecdsa_sk", KeyAlgoSKECDSA256, CertAlgoSKECDSA256v01)
	checkOpenSSHKey(t, "ecdsa384_sk", KeyAlgoSKECDSA384, CertAlgoSKECDSA384v01)
}

func TestAnECDSASecurityKeyHasTheCurveOfItsName(t *testing.T) {
	blob := opensshPublicKey(t, "ecdsa384_sk.pub").Marshal()
	for _, algo := range []string{KeyAlgoSKECDSA256, KeyAlgoWebAuthnSKECDSA384} {
		_, rest, ok := parseString(blob)
		require.True(t, ok)
		_, err := ParsePublicKey(append(appendString(nil, algo), rest...))
		assert.Error(t, err, algo)
	}
}

// browserKey signs as a security key does for a web page.
type browserKey struct {
	key        *ecdsa.PrivateKey
	flags      byte
	origin     string
	extensions []byte
	clientData func(challenge string) string
}

func newBrowserKey(t *testing.T, curve elliptic.Curve) *browserKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return &browserKey{key: key, flags: flagUserPresence, origin: "https://example.com"}
}

func (b *browserKey) PublicKey() PublicKey {
	return &skECDSAPublicKey{application: "example.com", PublicKey: b.key.PublicKey}
}

func (b *browserKey) Sign(_ io.Reader, data []byte) (*Signature, error) {
	challenge := base64.RawURLEncoding.EncodeToString(data)
	client := `{"type":"webauthn.get","challenge":"` + challenge + `","origin":"` + b.origin + `","crossOrigin":false}`
	if b.clientData != nil {
		client = b.clientData(challenge)
	}
	app, hash := sha256.Sum256([]byte("example.com")), sha256.Sum256([]byte(client))
	signed := binary.BigEndian.AppendUint32(append(app[:], b.flags), 7)
	signed = append(append(signed, b.extensions...), hash[:]...)
	format := KeyAlgoWebAuthnSKECDSA256
	digest := sha256.Sum256(signed)
	sum := digest[:]
	if b.key.Curve == elliptic.P384() {
		format = KeyAlgoWebAuthnSKECDSA384
		digest := sha512.Sum384(signed)
		sum = digest[:]
	}
	r, s, err := ecdsa.Sign(rand.Reader, b.key, sum)
	if err != nil {
		return nil, err
	}
	return &Signature{
		Format: format,
		Blob:   Marshal(struct{ R, S *big.Int }{r, s}),
		Rest:   Marshal(webAuthnFields{b.flags, 7, b.origin, []byte(client), b.extensions}),
	}, nil
}

func TestASignatureOfABrowser(t *testing.T) {
	key := opensshPublicKey(t, "webauthn.pub")
	data := sshsigData("unittest", opensshFile(t, "webauthn.message"))
	sig := sshsigSignature(t, "webauthn.sig", key, "unittest")
	require.Equal(t, KeyAlgoWebAuthnSKECDSA256, sig.Format)
	assert.NoError(t, key.Verify(data, sig))
	assert.ErrorContains(t, key.Verify(append(data, 0), sig), "other data")

	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		for _, test := range []struct {
			what   string
			change func(b *browserKey)
			err    string
		}{
			{"a usual one", func(*browserKey) {}, ""},
			{"extensions", func(b *browserKey) { b.flags |= 0x80; b.extensions = []byte{0xa0} }, ""},
			{"extensions and no flag", func(b *browserKey) { b.extensions = []byte{0xa0} }, "malformed"},
			{"a flag and no extensions", func(b *browserKey) { b.flags |= 0x80 }, "malformed"},
			{"attested data", func(b *browserKey) { b.flags |= 0x40 }, "malformed"},
			{"a quote in the origin", func(b *browserKey) { b.origin = `a","origin":"b` }, "malformed"},
			{"nobody there", func(b *browserKey) { b.flags = 0 }, "user presence"},
			{"another purpose", func(b *browserKey) {
				b.clientData = func(challenge string) string {
					return `{"type":"webauthn.create","challenge":"` + challenge + `","origin":"` + b.origin + `"}`
				}
			}, "other data"},
		} {
			browser := newBrowserKey(t, curve)
			test.change(browser)
			sig, err := browser.Sign(nil, []byte("data"))
			require.NoError(t, err)
			err = browser.PublicKey().Verify([]byte("data"), sig)
			if test.err == "" {
				assert.NoError(t, err, test.what)
				sig.Blob[len(sig.Blob)-1] ^= 1
				assert.Error(t, browser.PublicKey().Verify([]byte("data"), sig), test.what)
			} else {
				assert.ErrorContains(t, err, test.err, test.what)
			}
		}
	}
}

func TestASignatureOfABrowserSignsIn(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		browser := newBrowserKey(t, curve)
		sig, err := browser.Sign(nil, nil)
		require.NoError(t, err)
		serve := func(algos ...string) string {
			return echoServer(t, func(c *ServerConfig) {
				c.PublicKeyAuthAlgorithms = algos
				c.PublicKeyCallback = func(ConnMetadata, PublicKey) (*Permissions, error) { return nil, nil }
			})
		}
		config := peerConfig(PublicKeys(browser))
		echo(t, dialPeer(t, serve(browser.PublicKey().Type(), sig.Format), config), 1000)
		// A server takes the format only when its config names it.
		_, err = Dial("tcp", serve(browser.PublicKey().Type()), config)
		assert.ErrorContains(t, err, "unable to authenticate")
	}
}

func TestTheNewAlgorithmsAreNoDefaults(t *testing.T) {
	added := []string{KeyAlgoSKECDSA384, KeyAlgoWebAuthnSKECDSA256, KeyAlgoWebAuthnSKECDSA384}
	assert.Subset(t, SupportedAlgorithms().PublicKeyAuths, added)
	for _, name := range append(added, KeyAlgoMLDSA87P384) {
		assert.NotContains(t, defaultPubKeyAuthAlgos, name)
	}
	assert.NotContains(t, defaultHostKeyAlgos, KeyAlgoMLDSA87P384)
	assert.NotContains(t, defaultHostKeyAlgos, CertAlgoMLDSA87P384)
}
