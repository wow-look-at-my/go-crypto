// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package sntrup761

import (
	"crypto/rand"
	"math"
	mathrand "math/rand/v2"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSortMatchesTheLibrary(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(1, 2))
	for n := range 130 {
		got := make([]uint32, n)
		for i := range got {
			got[i] = random.Uint32()
		}
		if n > 3 {
			got[0], got[1], got[2], got[3] = math.MaxUint32, 0, 1<<31, 1<<31-1
		}
		want := slices.Clone(got)
		slices.Sort(want)
		sortUint32(got)
		assert.Equal(t, want, got, "length %d", n)
	}
}

func TestDecodeReadsWhatEncodeWrote(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(3, 4))
	for n := range 40 {
		for _, top := range []uint16{1, 2, 200, 256, 257, 1531, 4591, 16383} {
			values, m := make([]uint16, n), make([]uint16, n)
			for i := range m {
				m[i] = 1 + uint16(random.UintN(uint(top)))
				values[i] = uint16(random.UintN(uint(m[i])))
			}
			got := make([]uint16, n)
			decode(got, encode(nil, values, m), m)
			require.Equal(t, values, got, "%d values below %d", n, top)
		}
	}
}

func TestFreezeMatchesTheRemainder(t *testing.T) {
	for x := int32(-q); x <= q; x++ {
		three, field := int32(f3Freeze(int16(x))), int32(fqFreeze(x*q12))
		require.LessOrEqual(t, max(three, -three), int32(1), "%d", x)
		require.Zero(t, (x-three)%3, "%d", x)
		require.LessOrEqual(t, max(field, -field), int32(q12), "%d", x)
		require.Zero(t, (x*q12-field)%q, "%d", x)
	}
}

func TestInversesMultiplyToOne(t *testing.T) {
	short, err := randomShort(rand.Reader)
	require.NoError(t, err)
	product := rqMultiply(rqRecip3(short), short)
	assert.Equal(t, fqRecip(3), product[0])
	assert.Equal(t, [p - 1]int16{}, [p - 1]int16(product[1:]))

	_, failed := r3Recip(&[p]int8{})
	assert.NotZero(t, failed)
	one, failed := r3Recip(&[p]int8{1})
	assert.Zero(t, failed)
	assert.Equal(t, &[p]int8{1}, one)
}

func TestShortHasItsWeight(t *testing.T) {
	for range 10 {
		r, err := randomShort(rand.Reader)
		require.NoError(t, err)
		assert.Zero(t, weightMask(r))
		assert.Equal(t, r, smallDecode(smallEncode(r)))
	}
	assert.EqualValues(t, -1, weightMask(&[p]int8{}))
}
