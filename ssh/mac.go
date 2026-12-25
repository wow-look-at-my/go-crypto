// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

// Message authentication support

import (
	"crypto/fips140"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"slices"

	"golang.org/x/crypto/ssh/internal/umac"
)

type macMode struct {
	keySize int
	etm     bool
	new     func(key []byte) hash.Hash
}

// truncatingMAC wraps around a hash.Hash and truncates the output digest to
// a given size.
type truncatingMAC struct {
	length int
	hmac   hash.Hash
}

func (t truncatingMAC) Write(data []byte) (int, error) {
	return t.hmac.Write(data)
}

func (t truncatingMAC) Sum(in []byte) []byte {
	out := t.hmac.Sum(in)
	return out[:len(in)+t.length]
}

func (t truncatingMAC) Reset() {
	t.hmac.Reset()
}

func (t truncatingMAC) Size() int {
	return t.length
}

func (t truncatingMAC) BlockSize() int { return t.hmac.BlockSize() }

// macModes defines the supported MACs. MACs not included are not supported
// and will not be negotiated, even if explicitly configured. When FIPS mode is
// enabled, only FIPS-approved algorithms are included.
var macModes = map[string]*macMode{}

func init() {
	macModes[HMACSHA512ETM] = &macMode{64, true, func(key []byte) hash.Hash {
		return hmac.New(sha512.New, key)
	}}
	macModes[HMACSHA256ETM] = &macMode{32, true, func(key []byte) hash.Hash {
		return hmac.New(sha256.New, key)
	}}
	macModes[HMACSHA512] = &macMode{64, false, func(key []byte) hash.Hash {
		return hmac.New(sha512.New, key)
	}}
	macModes[HMACSHA256] = &macMode{32, false, func(key []byte) hash.Hash {
		return hmac.New(sha256.New, key)
	}}

	if fips140.Enabled() {
		defaultMACs = slices.DeleteFunc(defaultMACs, func(algo string) bool {
			_, ok := macModes[algo]
			return !ok
		})
		return
	}

	macModes[HMACSHA1] = &macMode{20, false, func(key []byte) hash.Hash {
		return hmac.New(sha1.New, key)
	}}
	macModes[InsecureHMACSHA196] = &macMode{20, false, func(key []byte) hash.Hash {
		return truncatingMAC{12, hmac.New(sha1.New, key)}
	}}
	macModes[InsecureHMACMD5] = &macMode{16, false, func(key []byte) hash.Hash {
		return hmac.New(md5.New, key)
	}}
	macModes[InsecureHMACMD596] = &macMode{16, false, func(key []byte) hash.Hash {
		return truncatingMAC{12, hmac.New(md5.New, key)}
	}}
	macModes[UMAC64] = &macMode{16, false, newUMAC(8)}
	macModes[UMAC128] = &macMode{16, false, newUMAC(16)}

	for etm, plain := range map[string]string{
		HMACSHA1ETM: HMACSHA1, UMAC64ETM: UMAC64, UMAC128ETM: UMAC128, InsecureHMACSHA196ETM: InsecureHMACSHA196,
		InsecureHMACMD5ETM: InsecureHMACMD5, InsecureHMACMD596ETM: InsecureHMACMD596,
	} {
		macModes[etm] = &macMode{macModes[plain].keySize, true, macModes[plain].new}
	}
}

// umacHash gives UMAC the form of an HMAC, whose input starts with the
// sequence number. UMAC takes that as its nonce.
type umacHash struct {
	mac    *umac.MAC
	size   int
	packet []byte
}

func newUMAC(size int) func(key []byte) hash.Hash {
	return func(key []byte) hash.Hash {
		mac, err := umac.New(key, size)
		if err != nil {
			// The key and the size are of this file, so they fit.
			panic(err)
		}
		return &umacHash{mac: mac, size: size}
	}
}

func (u *umacHash) Write(data []byte) (int, error) {
	u.packet = append(u.packet, data...)
	return len(data), nil
}

func (u *umacHash) Sum(in []byte) []byte {
	var nonce [8]byte
	copy(nonce[4:], u.packet[:4])
	return append(in, u.mac.Sum(nonce, u.packet[4:])...)
}

func (u *umacHash) Reset()         { u.packet = u.packet[:0] }
func (u *umacHash) Size() int      { return u.size }
func (u *umacHash) BlockSize() int { return 1 }
