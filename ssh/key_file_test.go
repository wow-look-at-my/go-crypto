// Copyright The Go Authors. All rights reserved. Use of this source code is
// governed by a BSD-style license that can be found in the LICENSE file.

package ssh

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func keyFile(t *testing.T, name string) []byte {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("testdata", "keyfiles", name))
	require.NoError(t, err)
	return text
}

// ssh-keygen made the files: one key without a passphrase, and the same key with each cipher.
func TestTheFileOfASecurityKeyOpensWithEachCipher(t *testing.T) {
	parsed, err := ParseRawPrivateKey(keyFile(t, "plain-ed25519"))
	require.NoError(t, err)
	plain := parsed.(*SKPrivateKey)
	assert.Equal(t, KeyAlgoSKED25519, plain.PublicKey.Type())
	assert.Equal(t, byte(1), plain.Flags)
	assert.NotEmpty(t, plain.KeyHandle)
	block, _ := pem.Decode(keyFile(t, "plain-ed25519"))
	assert.Contains(t, string(block.Bytes), string(plain.Marshal()))

	for _, name := range []string{"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "aes128-ctr", "aes192-ctr",
		"aes256-ctr", "aes128-gcm", "aes256-gcm", "chacha20-poly1305"} {
		file := keyFile(t, name)
		sealed, err := ParseRawPrivateKeyWithPassphrase(file, []byte("a passphrase"))
		require.NoError(t, err, name)
		assert.Equal(t, plain, sealed, name)
		_, err = ParseRawPrivateKeyWithPassphrase(file, []byte("another passphrase"))
		require.ErrorIs(t, err, x509.IncorrectPasswordError, name)
		_, err = ParseRawPrivateKey(file)
		var missing *PassphraseMissingError
		require.ErrorAs(t, err, &missing, name)
		assert.Equal(t, plain.PublicKey, missing.PublicKey, name)
	}
	for name, algorithm := range map[string]string{"plain-ecdsa": KeyAlgoSKECDSA256, "../openssh/ecdsa384_sk": KeyAlgoSKECDSA384} {
		parsed, err := ParseRawPrivateKey(keyFile(t, name))
		require.NoError(t, err, name)
		assert.Equal(t, algorithm, parsed.(*SKPrivateKey).PublicKey.Type())
	}
	_, err = NewSignerFromKey(plain)
	assert.Error(t, err, "only the device signs")
}

// openssl made the files, each from the same key.
func TestEachEncryptedPKCS8FileOpensWithItsPassphrase(t *testing.T) {
	public := func(raw any, err error) []byte {
		t.Helper()
		require.NoError(t, err)
		signer, err := NewSignerFromKey(raw)
		require.NoError(t, err)
		return signer.PublicKey().Marshal()
	}
	want := public(ParseRawPrivateKey(keyFile(t, "sealed/plain")))
	for _, name := range []string{"pbkdf2-aes256", "pbkdf2-aes128-sha512", "pbkdf2-3des", "scrypt", "pbe-sha1-3des", "pbe-sha1-2des"} {
		t.Run(name, func(t *testing.T) {
			file := keyFile(t, "sealed/"+name)
			assert.Equal(t, want, public(ParseRawPrivateKeyWithPassphrase(file, []byte("sesame"))))
			_, err := ParseRawPrivateKeyWithPassphrase(file, []byte("wrong"))
			assert.ErrorIs(t, err, x509.IncorrectPasswordError)
			_, err = ParseRawPrivateKey(file)
			var missing *PassphraseMissingError
			assert.ErrorAs(t, err, &missing)
		})
	}
	// No passphrase opens RC4 here, so the error is not that one is missing.
	rc4 := []byte{0x30, 0x10, 0x30, 0x0c, 0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x01, 0x04, 0x00}
	block := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: rc4})
	_, err := ParseRawPrivateKey(block)
	assert.ErrorContains(t, err, "unsupported algorithm")
	_, err = ParseRawPrivateKeyWithPassphrase(block, []byte("sesame"))
	assert.ErrorContains(t, err, "unsupported algorithm")
	_, err = ParseRawPrivateKey(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")}))
	assert.Error(t, err)
}

func TestOnlyAContextThatCanEndLetsAKeyFileTakeManyRounds(t *testing.T) {
	options := string(Marshal(struct {
		Salt   string
		Rounds uint32
	}{"salt", 1 << 30}))
	sealed := make([]byte, 32)
	_, err := openKeyFile(context.Background(), CipherAES256CTR, options, sealed, nil, []byte("sesame"))
	assert.ErrorContains(t, err, "exceed maximum")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = openKeyFile(ctx, CipherAES256CTR, options, sealed, nil, []byte("sesame"))
	assert.ErrorIs(t, err, context.Canceled)
}

func TestAKeyFileOfTheWrongFormIsAnError(t *testing.T) {
	options := string(Marshal(struct {
		Salt   string
		Rounds uint32
	}{"salt", 1}))
	for says, c := range map[string]struct {
		cipher, options string
		sealed, tag     []byte
	}{
		`unknown cipher "rot13"`: {"rot13", options, make([]byte, 32), nil},
		"block size":             {CipherAES256CTR, options, make([]byte, 5), nil},
		"of the tag":             {CipherAES256GCM, options, make([]byte, 32), make([]byte, 4)},
		"unmarshal":              {CipherAES256CTR, "x", make([]byte, 32), nil},
	} {
		_, err := openKeyFile(t.Context(), c.cipher, c.options, c.sealed, c.tag, []byte("sesame"))
		assert.ErrorContains(t, err, strings.TrimSpace(says))
	}

	parsed, err := ParseRawPrivateKey(keyFile(t, "plain-ed25519"))
	require.NoError(t, err)
	key := parsed.(*SKPrivateKey)
	public, private := key.PublicKey.Marshal(), append(key.Marshal(), Marshal(struct{ Comment string }{"c"})...)
	again, err := parseOpenSSHSKPrivateKey(public, private)
	require.NoError(t, err)
	assert.Equal(t, key, again)
	_, err = parseOpenSSHSKPrivateKey(public, append(private, 7))
	assert.Error(t, err, "the padding is wrong")
	_, err = parseOpenSSHSKPrivateKey(public, public)
	assert.Error(t, err, "the file is cut")
	_, err = parseOpenSSHSKPrivateKey(public, private[1:])
	assert.ErrorContains(t, err, "does not match")
	_, err = parseOpenSSHSKPrivateKey([]byte("x"), private)
	assert.ErrorContains(t, err, "embedded public key")
}
