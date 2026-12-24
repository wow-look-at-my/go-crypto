// Copyright (c) Ted Krovetz. This is a port of umac.c from OpenSSH.
// The LICENSE file of this directory has the notice as the reference has it.
//
// Permission to use, copy, modify, and distribute this software and its
// documentation for any purpose and with or without fee, is hereby granted
// provided that the above copyright notice appears in all copies and in
// supporting documentation, and that the name of the copyright holder not be
// used in advertising or publicity pertaining to distribution of the software
// without specific, written prior permission.

// Package umac is UMAC-64 and UMAC-128 (RFC 4418) as OpenSSH uses them.
package umac

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

const (
	keySize    = 16
	maxStreams = 4
	blockSize  = 1024 // the message bytes one NH hash takes
	padSize    = 32   // NH takes a multiple of this
	keyShift   = 4    // the words between the NH keys of streams

	p36 = 0x0000000FFFFFFFFB
	p64 = 0xFFFFFFFFFFFFFFC5
	m36 = 0x0000000FFFFFFFFF
)

// The indexes that keep the key streams of kdf apart.
const (
	kdfPad = iota
	kdfNH
	kdfPoly
	kdfInner
	kdfTranslate
)

// stream holds the keys of one 32-bit part of the tag, past its NH key.
type stream struct {
	poly      uint64
	inner     [4]uint64
	translate uint32
}

// MAC makes UMAC tags with one key.
type MAC struct {
	pad     cipher.Block
	nhKey   [blockSize/4 + keyShift*(maxStreams-1)]uint32
	streams []stream
}

// New makes the MAC for a 16-byte key.
func New(key []byte, size int) (*MAC, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("umac: the key has %d bytes, not %d", len(key), keySize)
	}
	if size != 8 && size != 16 {
		return nil, fmt.Errorf("umac: the tag size is %d, not 8 or 16", size)
	}
	prf, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("umac: %w", err)
	}
	pad, err := aes.NewCipher(kdf(prf, kdfPad, keySize))
	if err != nil {
		return nil, fmt.Errorf("umac: %w", err)
	}

	m := &MAC{pad: pad, streams: make([]stream, size/4)}
	nhKey := kdf(prf, kdfNH, 4*len(m.nhKey))
	for i := range m.nhKey {
		m.nhKey[i] = binary.BigEndian.Uint32(nhKey[4*i:])
	}

	n := len(m.streams)
	poly := kdf(prf, kdfPoly, 24*n)
	inner := kdf(prf, kdfInner, 64*n)
	translate := kdf(prf, kdfTranslate, 4*n)
	for i := range m.streams {
		s := &m.streams[i]
		// poly64 needs a key of this domain: it leaves the carries room.
		s.poly = binary.BigEndian.Uint64(poly[24*i:]) & 0x01ffffff01ffffff
		for j := range s.inner {
			s.inner[j] = binary.BigEndian.Uint64(inner[64*i+32+8*j:]) % p36
		}
		s.translate = binary.BigEndian.Uint32(translate[4*i:])
	}
	return m, nil
}

// Sum returns the tag of a message under an 8-byte nonce.
func (m *MAC) Sum(nonce [8]byte, message []byte) []byte {
	tag := make([]byte, 4*len(m.streams))
	m.hash(tag, message)

	var pad [aes.BlockSize]byte
	copy(pad[:], nonce[:])
	from := 0
	if len(tag) == 8 {
		// Nonces that differ in the last bit share one block, a half each.
		from = 8 * int(nonce[7]&1)
		pad[7] &^= 1
	}
	m.pad.Encrypt(pad[:], pad[:])
	for i := range tag {
		tag[i] ^= pad[from+i]
	}
	return tag
}

// hash writes the UHASH of a message.
func (m *MAC) hash(tag, message []byte) {
	n := len(m.streams)
	if len(message) <= blockSize {
		sums := m.nhLast(message)
		for i := range n {
			binary.BigEndian.PutUint32(tag[4*i:], m.streams[i].finish(sums[i]))
		}
		return
	}

	sums := [maxStreams]uint64{1, 1, 1, 1}
	for len(message) >= blockSize {
		m.mix(&sums, m.nh(message[:blockSize], blockSize))
		message = message[blockSize:]
	}
	if len(message) > 0 {
		m.mix(&sums, m.nhLast(message))
	}
	for i := range n {
		sum := sums[i]
		if sum >= p64 {
			sum -= p64
		}
		binary.BigEndian.PutUint32(tag[4*i:], m.streams[i].finish(sum))
	}
}

// nhLast hashes at most one block, with zeroes after it. An empty one counts as padSize zeroes.
func (m *MAC) nhLast(data []byte) [maxStreams]uint64 {
	var block [blockSize]byte
	copy(block[:], data)
	padded := max((len(data)+padSize-1)&^(padSize-1), padSize)
	return m.nh(block[:padded], len(data))
}

// nh is the NH hash of each stream. size is the length of the data with no padding.
func (m *MAC) nh(data []byte, size int) (sums [maxStreams]uint64) {
	for i := range m.streams {
		sums[i] = nhStream(m.nhKey[keyShift*i:], data) + uint64(size)*8
	}
	return sums
}

func nhStream(key []uint32, data []byte) (sum uint64) {
	for len(data) >= padSize && len(key) >= padSize/4 {
		d, k := (*[padSize]byte)(data), (*[padSize / 4]uint32)(key)
		sum += uint64(k[0]+binary.LittleEndian.Uint32(d[0:])) * uint64(k[4]+binary.LittleEndian.Uint32(d[16:]))
		sum += uint64(k[1]+binary.LittleEndian.Uint32(d[4:])) * uint64(k[5]+binary.LittleEndian.Uint32(d[20:]))
		sum += uint64(k[2]+binary.LittleEndian.Uint32(d[8:])) * uint64(k[6]+binary.LittleEndian.Uint32(d[24:]))
		sum += uint64(k[3]+binary.LittleEndian.Uint32(d[12:])) * uint64(k[7]+binary.LittleEndian.Uint32(d[28:]))
		data, key = data[padSize:], key[padSize/4:]
	}
	return sum
}

// mix adds the NH hashes of one block to the polynomial hash of each stream.
func (m *MAC) mix(sums *[maxStreams]uint64, data [maxStreams]uint64) {
	for i := range m.streams {
		key := m.streams[i].poly
		if data[i]>>32 == 0xffffffff {
			sums[i] = poly64(sums[i], key, p64-1)
			sums[i] = poly64(sums[i], key, data[i]-59)
		} else {
			sums[i] = poly64(sums[i], key, data[i])
		}
	}
}

// poly64 is cur*key + data mod p64, for data below p64. The result can be p64 or more.
func poly64(cur, key, data uint64) uint64 {
	keyHi, keyLo := key>>32, key&0xffffffff
	curHi, curLo := cur>>32, cur&0xffffffff
	x := keyHi*curLo + curHi*keyLo

	res := (keyHi*curHi+x>>32)*59 + keyLo*curLo
	for _, add := range [2]uint64{x << 32, data} {
		res += add
		if res < add {
			res += 59
		}
	}
	return res
}

// finish is the inner-product hash of a sum, reduced mod p36.
func (s *stream) finish(sum uint64) uint32 {
	t := s.inner[0]*(sum>>48) + s.inner[1]*(sum>>32&0xffff) + s.inner[2]*(sum>>16&0xffff) + s.inner[3]*(sum&0xffff)
	t = t&m36 + 5*(t>>36)
	if t >= p36 {
		t -= p36
	}
	return uint32(t) ^ s.translate
}

// kdf returns size bytes of the key stream of an index.
func kdf(prf cipher.Block, index byte, size int) []byte {
	out := make([]byte, 0, size+aes.BlockSize)
	var in, block [aes.BlockSize]byte
	in[7] = index
	for len(out) < size {
		in[15]++
		prf.Encrypt(block[:], in[:])
		out = append(out, block[:]...)
	}
	return out[:size]
}
