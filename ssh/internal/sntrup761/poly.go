// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file is the arithmetic modulo x^p-x-1, with small coefficients and with coefficients modulo q.

package sntrup761

const (
	p   = 761
	q   = 4591
	w   = 286
	q12 = (q - 1) / 2
)

func f3Freeze(x int16) int8 {
	v := int32(x)
	return int8(v - 3*((10923*v+16384)>>15))
}

// fqFreeze returns x mod q, from -q12 to q12.
func fqFreeze(x int32) int16 {
	const (
		q16 = (0x10000 + q/2) / q
		q20 = (0x100000 + q/2) / q
		q28 = (0x10000000 + q/2) / q
	)
	x -= q * ((q16 * x) >> 16)
	x -= q * ((q20 * x) >> 20)
	return int16(x - q*((q28*x+0x8000000)>>28))
}

// fqRecip returns 1/a mod q, as a to the power q-2.
func fqRecip(a int16) int16 {
	r := a
	for range q - 3 {
		r = fqFreeze(int32(a) * int32(r))
	}
	return r
}

func weightMask(r *[p]int8) int8 {
	var weight int16
	for _, v := range r {
		weight += int16(v & 1)
	}
	return int8(nonzeroMask(weight - w))
}

// multiply returns f*g modulo x^p-x-1, with coefficients that are not reduced.
func multiply[S int8 | int16, T int16 | int32](f *[p]S, g *[p]int8) *[p]T {
	var fg [2*p - 1]T
	for i, a := range f {
		row := fg[i : i+p]
		for j, b := range g {
			row[j] += T(a) * T(b)
		}
	}
	for i := p; i < len(fg); i++ {
		fg[i-p] += fg[i]
	}
	for i := p; i < len(fg); i++ {
		fg[i-p+1] += fg[i]
	}
	return (*[p]T)(fg[:p])
}

func r3Multiply(f, g *[p]int8) *[p]int8 {
	var h [p]int8
	for i, v := range multiply[int8, int16](f, g) {
		h[i] = f3Freeze(v)
	}
	return &h
}

func rqMultiply(f *[p]int16, g *[p]int8) *[p]int16 {
	var h [p]int16
	for i, v := range multiply[int16, int32](f, g) {
		h[i] = fqFreeze(v)
	}
	return &h
}

// inversion is the state of the constant-time division steps.
type inversion[T int8 | int16] struct {
	f, g, v, r [p + 1]T
	delta      int16
}

// newInversion starts the inversion of in, whose result is scaled by scale.
func newInversion[T int8 | int16](in *[p]int8, scale T) *inversion[T] {
	s := &inversion[T]{delta: 1}
	s.r[0] = scale
	s.f[0], s.f[p-1], s.f[p] = 1, -1, -1
	for i, c := range in {
		s.g[p-1-i] = T(c)
	}
	return s
}

// swap multiplies v by x, then exchanges f with g and v with r if the step needs it.
func (s *inversion[T]) swap() {
	copy(s.v[1:], s.v[:p])
	s.v[0] = 0
	swap := negativeMask(-s.delta) & nonzeroMask(int16(s.g[0]))
	s.delta ^= swap & (s.delta ^ -s.delta)
	s.delta++
	mask := T(swap)
	for i := range s.f {
		t := mask & (s.f[i] ^ s.g[i])
		s.f[i] ^= t
		s.g[i] ^= t
		t = mask & (s.v[i] ^ s.r[i])
		s.v[i] ^= t
		s.r[i] ^= t
	}
}

// shift divides g by x.
func (s *inversion[T]) shift() {
	copy(s.g[:p], s.g[1:])
	s.g[p] = 0
}

func r3Recip(in *[p]int8) (*[p]int8, int16) {
	s := newInversion[int8](in, 1)
	for range 2*p - 1 {
		sign := -int16(s.g[0]) * int16(s.f[0])
		s.swap()
		for i := range s.g {
			s.g[i] = f3Freeze(int16(s.g[i]) + sign*int16(s.f[i]))
			s.r[i] = f3Freeze(int16(s.r[i]) + sign*int16(s.v[i]))
		}
		s.shift()
	}
	var out [p]int8
	for i := range out {
		out[i] = s.f[0] * s.v[p-1-i]
	}
	return &out, nonzeroMask(s.delta)
}

// A nonzero in always has an inverse.
func rqRecip3(in *[p]int8) *[p]int16 {
	s := newInversion(in, fqRecip(3))
	for range 2*p - 1 {
		s.swap()
		f0, g0 := int32(s.f[0]), int32(s.g[0])
		for i := range s.g {
			s.g[i] = fqFreeze(f0*int32(s.g[i]) - g0*int32(s.f[i]))
			s.r[i] = fqFreeze(f0*int32(s.r[i]) - g0*int32(s.v[i]))
		}
		s.shift()
	}
	scale := int32(fqRecip(s.f[0]))
	var out [p]int16
	for i := range out {
		out[i] = fqFreeze(scale * int32(s.v[p-1-i]))
	}
	return &out
}

func encrypt(r *[p]int8, h *[p]int16) *[p]int16 {
	c := rqMultiply(h, r)
	for i, v := range c {
		c[i] = v - int16(f3Freeze(v))
	}
	return c
}

// decrypt returns the r of a valid c. Any other c gives w ones, then zeros.
func decrypt(c *[p]int16, f, ginv *[p]int8) *[p]int8 {
	var e [p]int8
	for i, v := range rqMultiply(c, f) {
		e[i] = f3Freeze(fqFreeze(3 * int32(v)))
	}
	r := r3Multiply(&e, ginv)
	keep := ^weightMask(r)
	for i := range w {
		r[i] = ((r[i] ^ 1) & keep) ^ 1
	}
	for i := w; i < p; i++ {
		r[i] &= keep
	}
	return r
}
