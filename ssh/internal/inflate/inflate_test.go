// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"compress/zlib"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// samples have long matches, short codes and noise.
func samples(random *rand.Rand) [][]byte {
	noise := make([]byte, 70_000)
	_, _ = random.Read(noise)
	skewed := make([]byte, 60_000)
	for i := range skewed {
		skewed[i] = byte(random.ExpFloat64() * 8)
	}
	return [][]byte{
		[]byte("a"), []byte("hello hello hello hello"), noise, bytes.Repeat([]byte{0}, 100_000), skewed,
		bytes.Repeat(noise[:40_000], 3), noise[:10],
	}
}

func TestOneStreamCarriesEveryPacket(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	out, in := newDeflater(), new(inflater)
	for range 5 {
		for _, sample := range samples(random) {
			packed, err := out.process(sample)
			require.NoError(t, err)
			got, err := in.process(packed)
			require.NoError(t, err)
			require.True(t, bytes.Equal(sample, got))
		}
	}
}

func TestAStreamCanBreakAnywhere(t *testing.T) {
	random := rand.New(rand.NewSource(2))
	for level := zlib.HuffmanOnly; level <= zlib.BestCompression; level++ {
		var packed bytes.Buffer
		zip, err := zlib.NewWriterLevel(&packed, level)
		require.NoError(t, err)
		want := bytes.Join(samples(random), nil)
		_, err = zip.Write(want)
		require.NoError(t, err)
		require.NoError(t, zip.Flush())
		in := new(inflater)
		var got []byte
		for packed.Len() > 0 {
			part, err := in.process(packed.Next(1 + random.Intn(300)))
			require.NoError(t, err)
			got = append(got, part...)
		}
		require.True(t, bytes.Equal(want, got), "level %d", level)
	}
}

func TestBadCompressedDataIsAnError(t *testing.T) {
	zlibHeader := []byte{0x78, 0x9c}
	for what, bad := range map[string][]byte{
		"another method":              {0x79, 0x9b},
		"a wrong check":               {0x78, 0x9d},
		"a preset dictionary":         {0x78, 0xbb},
		"a window that is too large":  {0x88, 0x1c},
		"a block of no kind":          append(zlibHeader, 0x07),
		"a stored block of two sizes": append(zlibHeader, 0x00, 1, 0, 0, 0),
		"a match before the start":    append(zlibHeader, 0x4b, 0x04, 0x92, 0, 0, 0),
		"too many literal codes":      append(zlibHeader, 0xfc, 0xff, 0xff, 0xff),
		"a code that is too full":     append(zlibHeader, 0x04, 0xc0, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0x49),
	} {
		_, err := new(inflater).process(bad)
		assert.ErrorIs(t, err, errInflate, what)
	}

	// A stream that ends is an error, as in OpenSSH.
	var packed bytes.Buffer
	zip := zlib.NewWriter(&packed)
	_, _ = zip.Write([]byte("the end"))
	require.NoError(t, zip.Close())
	_, err := new(inflater).process(packed.Bytes())
	assert.ErrorContains(t, err, "after its end")

	// A small packet cannot fill the memory.
	bomb, err := newDeflater().process(make([]byte, 2*maxPacket))
	require.NoError(t, err)
	require.Less(t, len(bomb), 4000)
	_, err = new(inflater).process(bomb)
	assert.ErrorContains(t, err, "too large")
}

func TestNoiseNeverBreaksTheInflater(t *testing.T) {
	random := rand.New(rand.NewSource(3))
	good, err := newDeflater().process(samples(random)[4])
	require.NoError(t, err)
	for range 3000 {
		bad := bytes.Clone(good[:random.Intn(len(good))])
		for range random.Intn(4) {
			if len(bad) > 0 {
				bad[random.Intn(len(bad))] = byte(random.Int())
			}
		}
		in := new(inflater)
		for len(bad) > 0 {
			n := 1 + random.Intn(len(bad))
			out, err := in.process(bad[:n])
			if err != nil {
				break
			}
			require.LessOrEqual(t, len(out), maxPacket+300)
			bad = bad[n:]
		}
	}
}
