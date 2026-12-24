// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package sntrup761 is the key encapsulation Streamlined NTRU Prime, with the parameters OpenSSH uses.
//
// It is a port of sntrup761.c of OpenSSH, which is from SUPERCOP.
// Public Domain, Authors: Daniel J. Bernstein, Chitchanok Chuengsatiansup,
// Tanja Lange, Christine van Vredendaal.
package sntrup761

import (
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	PublicKeySize  = 1158
	PrivateKeySize = 1763
	CiphertextSize = 1039
	SharedKeySize  = 32
)

const (
	hashSize    = 32
	smallSize   = (p + 3) / 4
	roundedSize = CiphertextSize - hashSize
)

// The first byte of each hash input says what the hash is for.
const (
	prefixRejected  = 0
	prefixSession   = 1
	prefixConfirm   = 2
	prefixInput     = 3
	prefixPublicKey = 4
)

// GenerateKey returns a new key pair made from the bytes of rand.
func GenerateKey(rand io.Reader) (public, private []byte, err error) {
	var g, ginv *[p]int8
	for {
		if g, err = randomSmall(rand); err != nil {
			return nil, nil, err
		}
		var failed int16
		if ginv, failed = r3Recip(g); failed == 0 {
			break
		}
	}
	f, err := randomShort(rand)
	if err != nil {
		return nil, nil, err
	}
	rho := make([]byte, smallSize)
	if err := readRandom(rand, rho); err != nil {
		return nil, nil, err
	}
	public = rqEncode(rqMultiply(rqRecip3(f), g))

	private = make([]byte, 0, PrivateKeySize)
	private = append(private, smallEncode(f)...)
	private = append(private, smallEncode(ginv)...)
	private = append(private, public...)
	private = append(private, rho...)
	private = append(private, hashPrefix(prefixPublicKey, public)...)
	return public, private, nil
}

// Encapsulate makes a shared key and the ciphertext that gives it to the holder of public.
func Encapsulate(rand io.Reader, public []byte) (ciphertext, shared []byte, err error) {
	if err := checkSize("public key", public, PublicKeySize); err != nil {
		return nil, nil, err
	}
	r, err := randomShort(rand)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, input := hide(r, public, hashPrefix(prefixPublicKey, public))
	return ciphertext, hashSession(prefixSession, input, ciphertext), nil
}

// Decapsulate returns the shared key of ciphertext.
// A ciphertext that Encapsulate did not make gives an unrelated key, and no error.
func Decapsulate(private, ciphertext []byte) (shared []byte, err error) {
	if err := checkSize("private key", private, PrivateKeySize); err != nil {
		return nil, err
	}
	if err := checkSize("ciphertext", ciphertext, CiphertextSize); err != nil {
		return nil, err
	}
	f, rest := smallDecode(private[:smallSize]), private[smallSize:]
	ginv, rest := smallDecode(rest[:smallSize]), rest[smallSize:]
	public, rest := rest[:PublicKeySize], rest[PublicKeySize:]
	rho, cache := rest[:smallSize], rest[smallSize:]

	r := decrypt(roundedDecode(ciphertext[:roundedSize]), f, ginv)
	again, input := hide(r, public, cache)
	mask := differentMask(ciphertext, again)
	for i := range input {
		input[i] ^= mask & (input[i] ^ rho[i])
	}
	return hashSession(prefixSession&^mask|prefixRejected&mask, input, ciphertext), nil
}

func checkSize(name string, b []byte, size int) error {
	if len(b) != size {
		return fmt.Errorf("sntrup761: %s is %d bytes, want %d", name, len(b), size)
	}
	return nil
}

// hide returns the ciphertext of r and the encoding of r.
func hide(r *[p]int8, public, cache []byte) (ciphertext, input []byte) {
	input = smallEncode(r)
	ciphertext = roundedEncode(encrypt(r, rqDecode(public)))
	confirm := append(hashPrefix(prefixInput, input), cache...)
	return append(ciphertext, hashPrefix(prefixConfirm, confirm)...), input
}

func differentMask(a, b []byte) byte {
	var different uint16
	for i := range a {
		different |= uint16(a[i] ^ b[i])
	}
	return byte(((different-1)>>8)&1) - 1
}

// hashPrefix returns the first half of the SHA-512 of prefix and in.
func hashPrefix(prefix byte, in []byte) []byte {
	x := make([]byte, 0, 1+len(in))
	x = append(append(x, prefix), in...)
	h := sha512.Sum512(x)
	return h[:hashSize:hashSize]
}

func hashSession(prefix byte, input, ciphertext []byte) []byte {
	return hashPrefix(prefix, append(hashPrefix(prefixInput, input), ciphertext...))
}

func readRandom(rand io.Reader, b []byte) error {
	if _, err := io.ReadFull(rand, b); err != nil {
		return fmt.Errorf("sntrup761: read random bytes: %w", err)
	}
	return nil
}

func randomWords(rand io.Reader) (*[p]uint32, error) {
	var b [4 * p]byte
	if err := readRandom(rand, b[:]); err != nil {
		return nil, err
	}
	var words [p]uint32
	for i := range words {
		words[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return &words, nil
}

func randomSmall(rand io.Reader) (*[p]int8, error) {
	words, err := randomWords(rand)
	if err != nil {
		return nil, err
	}
	var out [p]int8
	for i, v := range words {
		out[i] = int8(((v&0x3fffffff)*3)>>30) - 1
	}
	return &out, nil
}

// randomShort returns a random polynomial with exactly w coefficients that are not zero.
func randomShort(rand io.Reader) (*[p]int8, error) {
	words, err := randomWords(rand)
	if err != nil {
		return nil, err
	}
	for i := range words {
		if i < w {
			words[i] &^= 1
		} else {
			words[i] = words[i]&^2 | 1
		}
	}
	sortUint32(words[:])
	var out [p]int8
	for i, v := range words {
		out[i] = int8(v&3) - 1
	}
	return &out, nil
}
