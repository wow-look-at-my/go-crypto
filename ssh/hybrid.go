// Copyright The Go Authors. All rights reserved. Use of this source code is
// governed by a BSD-style license that can be found in the LICENSE file.

// hybrid.go holds kem.

package ssh

import (
	"crypto"
	stdecdh "crypto/ecdh"
	"crypto/fips140"
	"crypto/mlkem"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh/internal/sntrup761"
)

// A kem is a post-quantum key encapsulation.
type kem struct {
	publicSize, ciphertextSize int

	// generate makes a public key, and the function that opens what is sealed to it.
	generate func(rand io.Reader) (public []byte, open func(ciphertext []byte) ([]byte, error), err error)

	seal func(rand io.Reader, public []byte) (ciphertext, secret []byte, err error)
}

var mlkem768 = kem{
	publicSize:     mlkem.EncapsulationKeySize768,
	ciphertextSize: mlkem.CiphertextSize768,
	generate: func(rand io.Reader) ([]byte, func([]byte) ([]byte, error), error) {
		seed := make([]byte, mlkem.SeedSize)
		if _, err := io.ReadFull(rand, seed); err != nil {
			return nil, nil, err
		}
		key, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, nil, err
		}
		return key.EncapsulationKey().Bytes(), key.Decapsulate, nil
	},
	seal: func(_ io.Reader, public []byte) ([]byte, []byte, error) {
		key, err := mlkem.NewEncapsulationKey768(public)
		if err != nil {
			return nil, nil, err
		}
		secret, ciphertext := key.Encapsulate()
		return ciphertext, secret, nil
	},
}

var sntrup = kem{
	publicSize:     sntrup761.PublicKeySize,
	ciphertextSize: sntrup761.CiphertextSize,
	generate: func(rand io.Reader) ([]byte, func([]byte) ([]byte, error), error) {
		public, private, err := sntrup761.GenerateKey(rand)
		if err != nil {
			return nil, nil, err
		}
		return public, func(ciphertext []byte) ([]byte, error) { return sntrup761.Decapsulate(private, ciphertext) }, nil
	},
	seal: sntrup761.Encapsulate,
}

// hybridKex joins a post-quantum method with a curve. The hash of both
// secrets is the shared secret.
type hybridKex struct {
	kem   kem
	curve stdecdh.Curve
	hash  crypto.Hash
}

// secret is the shared secret, as the exchange hash takes it.
func (k *hybridKex) secret(quantum []byte, mine *stdecdh.PrivateKey, theirs []byte) ([]byte, error) {
	point, err := k.curve.NewPublicKey(theirs)
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's %v public value is not valid: %w", k.curve, err)
	}
	classic, err := mine.ECDH(point)
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's %v public value is not valid: %w", k.curve, err)
	}
	h := k.hash.New()
	h.Write(quantum)
	h.Write(classic)
	digest := h.Sum(nil)
	K := make([]byte, stringLength(len(digest)))
	marshalString(K, digest)
	return K, nil
}

func (k *hybridKex) result(magics *handshakeMagics, hostKey, client, server, K []byte) *kexResult {
	h := k.hash.New()
	magics.write(h)
	writeString(h, hostKey)
	writeString(h, client)
	writeString(h, server)
	h.Write(K)
	return &kexResult{H: h.Sum(nil), K: K, HostKey: hostKey, Hash: k.hash}
}

func (k *hybridKex) Client(c packetConn, rand io.Reader, magics *handshakeMagics) (*kexResult, error) {
	public, open, err := k.kem.generate(rand)
	if err != nil {
		return nil, err
	}
	key, err := k.curve.GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	point := key.PublicKey().Bytes()
	hybrid := append(public, point...)
	if err := c.writePacket(Marshal(&kexECDHInitMsg{hybrid})); err != nil {
		return nil, err
	}
	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	var reply kexECDHReplyMsg
	if err := Unmarshal(packet, &reply); err != nil {
		return nil, err
	}
	theirs := reply.EphemeralPubKey
	if len(theirs) != k.kem.ciphertextSize+len(point) {
		return nil, errors.New("ssh: peer's hybrid public value has wrong length")
	}
	quantum, err := open(theirs[:k.kem.ciphertextSize])
	if err != nil {
		return nil, err
	}
	K, err := k.secret(quantum, key, theirs[k.kem.ciphertextSize:])
	if err != nil {
		return nil, err
	}
	result := k.result(magics, reply.HostKey, hybrid, theirs, K)
	result.Signature = reply.Signature
	return result, nil
}

func (k *hybridKex) Server(c packetConn, rand io.Reader, magics *handshakeMagics, priv AlgorithmSigner, algo string) (*kexResult, error) {
	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	var init kexECDHInitMsg
	if err := Unmarshal(packet, &init); err != nil {
		return nil, err
	}
	key, err := k.curve.GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	point := key.PublicKey().Bytes()
	theirs := init.ClientPubKey
	if len(theirs) != k.kem.publicSize+len(point) {
		return nil, errors.New("ssh: peer's hybrid public value has wrong length")
	}
	ciphertext, quantum, err := k.kem.seal(rand, theirs[:k.kem.publicSize])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's encapsulation key is not valid: %w", err)
	}
	K, err := k.secret(quantum, key, theirs[k.kem.publicSize:])
	if err != nil {
		return nil, err
	}
	hybrid := append(ciphertext, point...)
	result := k.result(magics, priv.PublicKey().Marshal(), theirs, hybrid, K)
	if result.Signature, err = signAndMarshal(priv, rand, result.H, algo); err != nil {
		return nil, err
	}
	reply := kexECDHReplyMsg{EphemeralPubKey: hybrid, HostKey: result.HostKey, Signature: result.Signature}
	if err := c.writePacket(Marshal(&reply)); err != nil {
		return nil, err
	}
	return result, nil
}

// oakleyGroup18 is the group called diffie-hellman-group18-sha512 in RFC 8268
// and Oakley a later group in RFC 3526.
//
//go:embed group18.hex
var oakleyGroup18 string

func init() {
	kexAlgoMap[KeyExchangeMLKEM768P256] = &hybridKex{mlkem768, stdecdh.P256(), crypto.SHA256}
	if fips140.Enabled() {
		return
	}
	kexAlgoMap[KeyExchangeSNTRUP761X25519] = &hybridKex{sntrup, stdecdh.X25519(), crypto.SHA512}
	kexAlgoMap[KeyExchangeSNTRUP761X25519OpenSSH] = kexAlgoMap[KeyExchangeSNTRUP761X25519]
	p, ok := new(big.Int).SetString(strings.Join(strings.Fields(oakleyGroup18), ""), 16)
	if !ok {
		panic("ssh: the prime of group 18 is broken")
	}
	kexAlgoMap[KeyExchangeDH18SHA512] = &dhGroup{
		g: big.NewInt(2), p: p, pMinus1: new(big.Int).Sub(p, bigOne), hashFunc: crypto.SHA512,
	}
}
