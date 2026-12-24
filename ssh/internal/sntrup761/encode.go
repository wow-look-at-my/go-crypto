// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file turns polynomials into bytes and back.

package sntrup761

func divmod(x uint32, m uint16) (uint32, uint16) {
	d := uint32(m)
	v := uint64(0x80000000 / d)
	part := uint32((uint64(x) * v) >> 31)
	x -= part * d
	quotient := part
	part = uint32((uint64(x) * v) >> 31)
	x -= part * d
	quotient += part
	x -= d
	quotient++
	mask := uint32(int32(x) >> 31)
	x += mask & d
	quotient += mask
	return quotient, uint16(x)
}

func mod(x uint32, m uint16) uint16 {
	_, r := divmod(x, m)
	return r
}

// encode appends to out the values r, where each r[i] is below m[i].
// The number of bytes depends on m only.
func encode(out []byte, r, m []uint16) []byte {
	if len(r) == 0 {
		return out
	}
	if len(r) == 1 {
		value := r[0]
		for limit := uint32(m[0]); limit > 1; limit = (limit + 255) >> 8 {
			out = append(out, byte(value))
			value >>= 8
		}
		return out
	}
	half := (len(r) + 1) / 2
	r2, m2 := make([]uint16, half), make([]uint16, half)
	i := 0
	for ; i < len(r)-1; i += 2 {
		m0 := uint32(m[i])
		value := uint32(r[i]) + uint32(r[i+1])*m0
		limit := uint32(m[i+1]) * m0
		for limit >= 16384 {
			out = append(out, byte(value))
			value >>= 8
			limit = (limit + 255) >> 8
		}
		r2[i/2], m2[i/2] = uint16(value), uint16(limit)
	}
	if i < len(r) {
		r2[i/2], m2[i/2] = r[i], m[i]
	}
	return encode(out, r2, m2)
}

// decode reads from s the values that encode wrote for the same m.
// Bytes that encode never writes still give values below m.
func decode(out []uint16, s []byte, m []uint16) {
	if len(m) == 0 {
		return
	}
	if len(m) == 1 {
		switch {
		case m[0] == 1:
			out[0] = 0
		case m[0] <= 256:
			out[0] = mod(uint32(s[0]), m[0])
		default:
			out[0] = mod(uint32(s[0])+uint32(s[1])<<8, m[0])
		}
		return
	}
	half := (len(m) + 1) / 2
	r2, m2 := make([]uint16, half), make([]uint16, half)
	low, scale := make([]uint32, half), make([]uint32, half)
	i := 0
	for ; i < len(m)-1; i += 2 {
		limit := uint32(m[i]) * uint32(m[i+1])
		switch {
		case limit > 256*16383:
			scale[i/2] = 256 * 256
			low[i/2] = uint32(s[0]) + 256*uint32(s[1])
			s = s[2:]
			m2[i/2] = uint16((((limit + 255) >> 8) + 255) >> 8)
		case limit >= 16384:
			scale[i/2] = 256
			low[i/2] = uint32(s[0])
			s = s[1:]
			m2[i/2] = uint16((limit + 255) >> 8)
		default:
			scale[i/2] = 1
			m2[i/2] = uint16(limit)
		}
	}
	if i < len(m) {
		m2[i/2] = m[i]
	}
	decode(r2, s, m2)
	for i = 0; i < len(m)-1; i += 2 {
		high, r0 := divmod(low[i/2]+scale[i/2]*uint32(r2[i/2]), m[i])
		out[i], out[i+1] = r0, mod(high, m[i+1])
	}
	if i < len(m) {
		out[i] = r2[i/2]
	}
}

// limits returns p copies of m.
func limits(m uint16) []uint16 {
	all := make([]uint16, p)
	for i := range all {
		all[i] = m
	}
	return all
}

// smallEncode packs several coefficients in each byte. The last one has a byte of its own.
func smallEncode(f *[p]int8) []byte {
	s := make([]byte, smallSize)
	for i, v := range f {
		s[i/4] += byte(v+1) << (2 * (i % 4))
	}
	return s
}

func smallDecode(s []byte) *[p]int8 {
	var f [p]int8
	for i := range f {
		f[i] = int8((s[i/4]>>(2*(i%4)))&3) - 1
	}
	return &f
}

func rqEncode(r *[p]int16) []byte {
	values := make([]uint16, p)
	for i, v := range r {
		values[i] = uint16(v + q12)
	}
	return encode(make([]byte, 0, PublicKeySize), values, limits(q))
}

func rqDecode(s []byte) *[p]int16 {
	var values [p]uint16
	decode(values[:], s, limits(q))
	var r [p]int16
	for i, v := range values {
		r[i] = int16(v) - q12
	}
	return &r
}

func roundedEncode(r *[p]int16) []byte {
	values := make([]uint16, p)
	for i, v := range r {
		values[i] = uint16(((int32(v) + q12) * 10923) >> 15)
	}
	return encode(make([]byte, 0, CiphertextSize), values, limits((q+2)/3))
}

func roundedDecode(s []byte) *[p]int16 {
	var values [p]uint16
	decode(values[:], s, limits((q+2)/3))
	var r [p]int16
	for i, v := range values {
		r[i] = int16(v)*3 - q12
	}
	return &r
}
