// Copyright The Go Authors. All rights reserved. Use of this source code is
// governed by a BSD-style license that can be found in the LICENSE file.

// pkcs8.go holds pbkdf2Hashes.

package ssh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"

	"golang.org/x/crypto/pkcs12"
	"golang.org/x/crypto/scrypt"
)

var (
	oidPBES2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidScrypt    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}
	oidTripleDES = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
)

// pbkdf2Hashes are the hashes of PBKDF2, by the name of their HMAC.
var pbkdf2Hashes = map[string]func() hash.Hash{
	"1.2.840.113549.2.7": sha1.New, "1.2.840.113549.2.8": sha256.New224, "1.2.840.113549.2.9": sha256.New,
	"1.2.840.113549.2.10": sha512.New384, "1.2.840.113549.2.11": sha512.New,
}

// aesCBCSizes are the key sizes of AES in CBC mode, by the name of the cipher.
var aesCBCSizes = map[string]int{
	"2.16.840.1.101.3.4.1.2": 16, "2.16.840.1.101.3.4.1.22": 24, "2.16.840.1.101.3.4.1.42": 32,
}

// encryptedPKCS8 is encryptedPrivateKeyInfo, see RFC 5958.
type encryptedPKCS8 struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

// parseEncryptedPKCS8 refuses an algorithm that no passphrase opens here.
func parseEncryptedPKCS8(der []byte) (*encryptedPKCS8, error) {
	var info encryptedPKCS8
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return nil, fmt.Errorf("ssh: invalid encrypted PKCS #8 key: %w", err)
	}
	if oid := info.Algorithm.Algorithm; !oid.Equal(oidPBES2) && !pkcs12.IsPBE(oid) {
		return nil, fmt.Errorf("ssh: unsupported algorithm %s of an encrypted PKCS #8 key", oid)
	}
	return &info, nil
}

// decrypt opens the key. A wrong passphrase can leave padding that looks right, so a key that does not parse is one.
func (info *encryptedPKCS8) decrypt(passphrase []byte) (any, error) {
	var der []byte
	var err error
	if info.Algorithm.Algorithm.Equal(oidPBES2) {
		der, err = info.decryptPBES2(passphrase)
	} else {
		der, err = pkcs12.DecryptPBE(info.Algorithm, info.Data, string(passphrase))
	}
	if errors.Is(err, pkcs12.ErrDecryption) {
		return nil, x509.IncorrectPasswordError
	}
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, x509.IncorrectPasswordError
	}
	return key, nil
}

func (info *encryptedPKCS8) decryptPBES2(passphrase []byte) ([]byte, error) {
	var params struct{ KDF, Cipher pkix.AlgorithmIdentifier }
	if _, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, fmt.Errorf("ssh: invalid encrypted PKCS #8 key: %w", err)
	}
	size, newCipher := aesCBCSizes[params.Cipher.Algorithm.String()], aes.NewCipher
	if params.Cipher.Algorithm.Equal(oidTripleDES) {
		size, newCipher = 24, des.NewTripleDESCipher
	}
	if size == 0 {
		return nil, fmt.Errorf("ssh: unsupported cipher %s of an encrypted PKCS #8 key", params.Cipher.Algorithm)
	}
	key, err := pkcs8Key(params.KDF, passphrase, size)
	if err != nil {
		return nil, err
	}
	block, err := newCipher(key)
	if err != nil {
		return nil, err
	}
	var iv []byte
	if _, err := asn1.Unmarshal(params.Cipher.Parameters.FullBytes, &iv); err != nil {
		return nil, fmt.Errorf("ssh: invalid encrypted PKCS #8 key: %w", err)
	}
	if len(iv) != block.BlockSize() || len(info.Data) == 0 || len(info.Data)%block.BlockSize() != 0 {
		return nil, errors.New("ssh: invalid length in an encrypted PKCS #8 key")
	}
	plain := make([]byte, len(info.Data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, info.Data)
	pad := int(plain[len(plain)-1])
	if pad == 0 || pad > block.BlockSize() || !bytes.HasSuffix(plain, bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, x509.IncorrectPasswordError
	}
	return plain[:len(plain)-pad], nil
}

// pkcs8Key makes the key of a cipher from a passphrase.
func pkcs8Key(kdf pkix.AlgorithmIdentifier, passphrase []byte, size int) ([]byte, error) {
	switch {
	case kdf.Algorithm.Equal(oidPBKDF2):
		var params struct {
			Salt       []byte
			Iterations int
			KeyLength  int                      `asn1:"optional"`
			PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(kdf.Parameters.FullBytes, &params); err != nil {
			return nil, fmt.Errorf("ssh: invalid encrypted PKCS #8 key: %w", err)
		}
		newHash := sha1.New
		if len(params.PRF.Algorithm) > 0 {
			if newHash = pbkdf2Hashes[params.PRF.Algorithm.String()]; newHash == nil {
				return nil, fmt.Errorf("ssh: unsupported hash %s of an encrypted PKCS #8 key", params.PRF.Algorithm)
			}
		}
		return pbkdf2.Key(newHash, string(passphrase), params.Salt, params.Iterations, size)
	case kdf.Algorithm.Equal(oidScrypt):
		var params struct {
			Salt      []byte
			N, R, P   int
			KeyLength int `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(kdf.Parameters.FullBytes, &params); err != nil {
			return nil, fmt.Errorf("ssh: invalid encrypted PKCS #8 key: %w", err)
		}
		return scrypt.Key(passphrase, params.Salt, params.N, params.R, params.P, size)
	}
	return nil, fmt.Errorf("ssh: unsupported key derivation %s of an encrypted PKCS #8 key", kdf.Algorithm)
}
