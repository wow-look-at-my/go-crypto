// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package ssh

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"fmt"
	"math/big"
	"slices"
)

// compositeComponent is the algorithm that a composite algorithm has next to
// ML-DSA. The sizes are the greatest ones.
type compositeComponent struct {
	privateKeySize, publicKeySize, signatureSize int

	generate        func() (componentPrivateKey, error)
	parsePrivateKey func(key []byte) (componentPrivateKey, error)
	parsePublicKey  func(key []byte) (componentPublicKey, error)
}

type componentPrivateKey interface {
	bytes() []byte
	public() componentPublicKey
	sign(message []byte) ([]byte, error)
}

type componentPublicKey interface {
	bytes() []byte
	verify(message, sig []byte) bool
}

var ed25519Component = &compositeComponent{
	privateKeySize: ed25519.SeedSize,
	publicKeySize:  ed25519.PublicKeySize,
	signatureSize:  ed25519.SignatureSize,
	generate: func() (componentPrivateKey, error) {
		_, key, err := ed25519.GenerateKey(nil)
		return componentEd25519PrivateKey(key), err
	},
	parsePrivateKey: func(key []byte) (componentPrivateKey, error) {
		if len(key) != ed25519.SeedSize {
			return nil, fmt.Errorf("second private key size %d", len(key))
		}
		return componentEd25519PrivateKey(ed25519.NewKeyFromSeed(key)), nil
	},
	parsePublicKey: func(key []byte) (componentPublicKey, error) {
		if len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("second public key size %d", len(key))
		}
		return componentEd25519PublicKey(slices.Clone(key)), nil
	},
}

type componentEd25519PrivateKey ed25519.PrivateKey

func (k componentEd25519PrivateKey) bytes() []byte {
	return ed25519.PrivateKey(k).Seed()
}

func (k componentEd25519PrivateKey) public() componentPublicKey {
	return componentEd25519PublicKey(ed25519.PrivateKey(k).Public().(ed25519.PublicKey))
}

func (k componentEd25519PrivateKey) sign(message []byte) ([]byte, error) {
	return ed25519.Sign(ed25519.PrivateKey(k), message), nil
}

type componentEd25519PublicKey ed25519.PublicKey

func (k componentEd25519PublicKey) bytes() []byte {
	return k
}

func (k componentEd25519PublicKey) verify(message, sig []byte) bool {
	return len(sig) == ed25519.SignatureSize && ed25519.Verify(ed25519.PublicKey(k), message, sig)
}

const (
	// p384Size is the size of a scalar, and of a coordinate.
	p384Size = 48
	// p384MPIntSize is the greatest size of a scalar as an mpint.
	p384MPIntSize = 4 + 1 + p384Size
)

// p384Component is ECDSA with SHA-384. The numbers and the point have the
// encoding of the SSH protocol.
var p384Component = &compositeComponent{
	privateKeySize: p384MPIntSize,
	publicKeySize:  4 + 1 + 2*p384Size,
	signatureSize:  2 * p384MPIntSize,
	generate: func() (componentPrivateKey, error) {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return (*componentP384PrivateKey)(key), nil
	},
	parsePrivateKey: func(key []byte) (componentPrivateKey, error) {
		d, rest, ok := parseInt(key)
		if !ok || len(rest) > 0 || d.Sign() <= 0 || d.BitLen() > 8*p384Size {
			return nil, fmt.Errorf("second private key size %d", len(key))
		}
		k, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), d.FillBytes(make([]byte, p384Size)))
		if err != nil {
			return nil, err
		}
		return (*componentP384PrivateKey)(k), nil
	},
	parsePublicKey: func(key []byte) (componentPublicKey, error) {
		point, rest, ok := parseString(key)
		if !ok || len(rest) > 0 {
			return nil, fmt.Errorf("second public key size %d", len(key))
		}
		k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), point)
		if err != nil {
			return nil, err
		}
		return (*componentP384PublicKey)(k), nil
	},
}

type componentP384PrivateKey ecdsa.PrivateKey

func (k *componentP384PrivateKey) bytes() []byte {
	d, err := (*ecdsa.PrivateKey)(k).Bytes()
	if err != nil {
		panic("ssh: internal error: " + err.Error())
	}
	return Marshal(struct{ D *big.Int }{new(big.Int).SetBytes(d)})
}

func (k *componentP384PrivateKey) public() componentPublicKey {
	return (*componentP384PublicKey)(&k.PublicKey)
}

func (k *componentP384PrivateKey) sign(message []byte) ([]byte, error) {
	digest := sha512.Sum384(message)
	r, s, err := ecdsa.Sign(rand.Reader, (*ecdsa.PrivateKey)(k), digest[:])
	if err != nil {
		return nil, err
	}
	return Marshal(struct{ R, S *big.Int }{r, s}), nil
}

type componentP384PublicKey ecdsa.PublicKey

func (k *componentP384PublicKey) bytes() []byte {
	point, err := (*ecdsa.PublicKey)(k).Bytes()
	if err != nil {
		panic("ssh: internal error: " + err.Error())
	}
	return appendString(nil, string(point))
}

func (k *componentP384PublicKey) verify(message, sig []byte) bool {
	var w struct{ R, S *big.Int }
	if err := Unmarshal(sig, &w); err != nil {
		return false
	}
	digest := sha512.Sum384(message)
	return ecdsa.Verify((*ecdsa.PublicKey)(k), digest[:], w.R, w.S)
}

func equalComponents(a, b componentPrivateKey) bool {
	return subtle.ConstantTimeCompare(a.bytes(), b.bytes()) == 1
}
