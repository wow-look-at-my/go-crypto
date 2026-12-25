// Copyright The Go Authors. All rights reserved. Use of this source code is
// governed by a BSD-style license that can be found in the LICENSE file.

// key_file.go holds keyFileCipher.

package ssh

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/x509"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/internal/poly1305"
	"golang.org/x/crypto/ssh/internal/bcrypt_pbkdf"
)

// keyFileCipher is a cipher of an OpenSSH private key file, with its sizes in bytes.
type keyFileCipher struct {
	block, key, iv, tag int
	open                func(key, iv, sealed, tag []byte) ([]byte, error)
}

// keyFileCiphers are the ciphers that ssh-keygen -Z takes.
var keyFileCiphers = map[string]keyFileCipher{
	"3des-cbc":             {8, 24, 8, 0, blockMode(des.NewTripleDESCipher, openCBC)},
	"aes128-cbc":           {16, 16, 16, 0, blockMode(aes.NewCipher, openCBC)},
	"aes192-cbc":           {16, 24, 16, 0, blockMode(aes.NewCipher, openCBC)},
	"aes256-cbc":           {16, 32, 16, 0, blockMode(aes.NewCipher, openCBC)},
	CipherAES128CTR:        {16, 16, 16, 0, blockMode(aes.NewCipher, openCTR)},
	CipherAES192CTR:        {16, 24, 16, 0, blockMode(aes.NewCipher, openCTR)},
	CipherAES256CTR:        {16, 32, 16, 0, blockMode(aes.NewCipher, openCTR)},
	CipherAES128GCM:        {16, 16, 12, 16, blockMode(aes.NewCipher, openGCM)},
	CipherAES256GCM:        {16, 32, 12, 16, blockMode(aes.NewCipher, openGCM)},
	CipherChaCha20Poly1305: {8, 64, 0, poly1305.TagSize, openChaCha20Poly1305},
}

// openKeyFile decrypts the private part of a key file with a passphrase. The file says how many rounds its key takes,
// so only a ctx that can end lets it take more than maxRounds.
func openKeyFile(ctx context.Context, cipherName, kdfOpts string, sealed, tag, passphrase []byte) ([]byte, error) {
	var opts struct {
		Salt   string
		Rounds uint32
	}
	if err := Unmarshal([]byte(kdfOpts), &opts); err != nil {
		return nil, err
	}

	// OpenSSH does not impose an upper bound on the bcrypt round count stored in the key file, but bcrypt_pbkdf cost is linear in rounds.
	const maxRounds = 1 << 11
	if ctx.Done() == nil && opts.Rounds > maxRounds {
		return nil, fmt.Errorf("ssh: bcrypt KDF rounds %d exceed maximum %d", opts.Rounds, maxRounds)
	}

	c, ok := keyFileCiphers[cipherName]
	if !ok {
		return nil, fmt.Errorf("ssh: unknown cipher %q of a private key", cipherName)
	}
	if len(sealed) == 0 || len(sealed)%c.block != 0 {
		return nil, errors.New("ssh: invalid encrypted private key length, not a multiple of the block size")
	}
	if len(tag) != c.tag {
		return nil, errors.New("ssh: invalid length of the tag of an encrypted private key")
	}
	k, err := bcrypt_pbkdf.KeyContext(ctx, passphrase, []byte(opts.Salt), int(opts.Rounds), c.key+c.iv)
	if err != nil {
		return nil, err
	}
	return c.open(k[:c.key], k[c.key:], sealed, tag)
}

// blockMode opens with a mode of a block cipher.
func blockMode(
	newCipher func(key []byte) (cipher.Block, error),
	open func(c cipher.Block, iv, sealed, tag []byte) ([]byte, error),
) func(key, iv, sealed, tag []byte) ([]byte, error) {
	return func(key, iv, sealed, tag []byte) ([]byte, error) {
		c, err := newCipher(key)
		if err != nil {
			return nil, err
		}
		return open(c, iv, sealed, tag)
	}
}

func openCBC(c cipher.Block, iv, sealed, _ []byte) ([]byte, error) {
	out := make([]byte, len(sealed))
	cipher.NewCBCDecrypter(c, iv).CryptBlocks(out, sealed)
	return out, nil
}

func openCTR(c cipher.Block, iv, sealed, _ []byte) ([]byte, error) {
	out := make([]byte, len(sealed))
	cipher.NewCTR(c, iv).XORKeyStream(out, sealed)
	return out, nil
}

func openGCM(c cipher.Block, iv, sealed, tag []byte) ([]byte, error) {
	gcm, err := cipher.NewGCM(c)
	if err != nil {
		return nil, err
	}
	out, err := gcm.Open(nil, iv, append(bytes.Clone(sealed), tag...), nil)
	if err != nil {
		return nil, x509.IncorrectPasswordError
	}
	return out, nil
}

// openChaCha20Poly1305 opens a packet of ssh with the number zero. A key file has no length to encrypt, so only the
// first half of the key is used.
func openChaCha20Poly1305(key, _, sealed, tag []byte) ([]byte, error) {
	c, err := chacha20.NewUnauthenticatedCipher(key[:chacha20.KeySize], make([]byte, chacha20.NonceSize))
	if err != nil {
		return nil, err
	}
	var polyKey [32]byte
	c.XORKeyStream(polyKey[:], polyKey[:])
	if !poly1305.Verify((*[poly1305.TagSize]byte)(tag), sealed, &polyKey) {
		return nil, x509.IncorrectPasswordError
	}
	c.SetCounter(1)
	out := make([]byte, len(sealed))
	c.XORKeyStream(out, sealed)
	return out, nil
}

// SKPrivateKey is the private key file of a key that a security key holds. The file has a handle, and only the
// security key can sign with it.
type SKPrivateKey struct {
	PublicKey PublicKey
	// Flags say what the security key asks of the user. The bit 0x01 is a touch, and 0x04 is a PIN.
	Flags               byte
	KeyHandle, Reserved []byte
}

// Marshal returns the key as an agent and ssh-sk-helper of OpenSSH take it.
func (k *SKPrivateKey) Marshal() []byte {
	return append(k.PublicKey.Marshal(), Marshal(struct {
		Flags               byte
		KeyHandle, Reserved []byte
	}{k.Flags, k.KeyHandle, k.Reserved})...)
}

// parseOpenSSHSKPrivateKey parses the private part of the file of a security key. It starts with the public key.
func parseOpenSSHSKPrivateKey(publicKey, private []byte) (*SKPrivateKey, error) {
	public, err := ParsePublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("ssh: failed to parse embedded public key: %w", err)
	}
	rest, ok := bytes.CutPrefix(private, publicKey)
	if !ok {
		return nil, errors.New("ssh: public key does not match private key")
	}
	var key struct {
		Flags               byte
		KeyHandle, Reserved []byte
		Comment             string
		Pad                 []byte `ssh:"rest"`
	}
	if err := Unmarshal(rest, &key); err != nil {
		return nil, err
	}
	if err := checkOpenSSHKeyPadding(key.Pad); err != nil {
		return nil, err
	}
	return &SKPrivateKey{PublicKey: public, Flags: key.Flags, KeyHandle: key.KeyHandle, Reserved: key.Reserved}, nil
}
