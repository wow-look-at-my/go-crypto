// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package sntrup761

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seeded is the random stream of the vectors: SHA-512 of the seed and a counter.
type seeded struct {
	seed    string
	counter uint64
	block   []byte
}

func (s *seeded) Read(b []byte) (int, error) {
	if len(s.block) == 0 {
		h := sha512.Sum512(binary.LittleEndian.AppendUint64([]byte(s.seed), s.counter))
		s.block = h[:]
		s.counter++
	}
	n := copy(b, s.block)
	s.block = s.block[n:]
	return n, nil
}

func TestRoundTrip(t *testing.T) {
	for range 12 {
		public, private, err := GenerateKey(rand.Reader)
		require.NoError(t, err)
		assert.Len(t, public, PublicKeySize)
		assert.Len(t, private, PrivateKeySize)

		ciphertext, shared, err := Encapsulate(rand.Reader, public)
		require.NoError(t, err)
		assert.Len(t, ciphertext, CiphertextSize)
		assert.Len(t, shared, SharedKeySize)

		got, err := Decapsulate(private, ciphertext)
		require.NoError(t, err)
		assert.Equal(t, shared, got)
	}
}

func TestChangedCiphertextGivesAnotherKey(t *testing.T) {
	public, private, err := GenerateKey(rand.Reader)
	require.NoError(t, err)
	ciphertext, shared, err := Encapsulate(rand.Reader, public)
	require.NoError(t, err)

	for _, at := range []int{0, 500, roundedSize - 1, roundedSize, CiphertextSize - 1} {
		changed := bytes.Clone(ciphertext)
		changed[at] ^= 0x80
		got, err := Decapsulate(private, changed)
		require.NoError(t, err)
		assert.Len(t, got, SharedKeySize)
		assert.NotEqual(t, shared, got, "byte %d", at)

		again, err := Decapsulate(private, changed)
		require.NoError(t, err)
		assert.Equal(t, got, again, "byte %d", at)
	}
}

func TestAnyBytesOfTheRightLengthAreRead(t *testing.T) {
	for _, fill := range []byte{0, 0x55, 0xff} {
		ciphertext, _, err := Encapsulate(rand.Reader, bytes.Repeat([]byte{fill}, PublicKeySize))
		require.NoError(t, err)
		assert.Len(t, ciphertext, CiphertextSize)

		shared, err := Decapsulate(
			bytes.Repeat([]byte{fill}, PrivateKeySize), bytes.Repeat([]byte{fill}, CiphertextSize))
		require.NoError(t, err)
		assert.Len(t, shared, SharedKeySize)
	}
}

func TestWrongLengthsAreErrors(t *testing.T) {
	for _, n := range []int{0, 1, PublicKeySize - 1, PublicKeySize + 1} {
		_, _, err := Encapsulate(rand.Reader, make([]byte, n))
		assert.ErrorContains(t, err, "public key")
	}
	for _, n := range []int{0, 1, PrivateKeySize - 1, PrivateKeySize + 1} {
		_, err := Decapsulate(make([]byte, n), make([]byte, CiphertextSize))
		assert.ErrorContains(t, err, "private key")
	}
	for _, n := range []int{0, 1, CiphertextSize - 1, CiphertextSize + 1} {
		_, err := Decapsulate(make([]byte, PrivateKeySize), make([]byte, n))
		assert.ErrorContains(t, err, "ciphertext")
	}
}

func TestShortRandomIsAnError(t *testing.T) {
	// The seed of this stream gives a polynomial with an inverse on the first draw.
	stream := func(n int64) io.Reader { return io.LimitReader(&seeded{seed: "sntrup761-a"}, n) }
	for _, n := range []int64{0, 4*p - 1, 4 * p, 8 * p, 8*p + smallSize - 1} {
		_, _, err := GenerateKey(stream(n))
		assert.Error(t, err, "%d bytes", n)
	}
	_, _, err := GenerateKey(stream(8*p + smallSize))
	assert.NoError(t, err)

	_, _, err = Encapsulate(stream(4*p-1), make([]byte, PublicKeySize))
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

// readVector reads a file of lines that are a name, a space and a value.
func readVector(t *testing.T, path string) map[string]string {
	t.Helper()
	text, err := os.ReadFile(path)
	require.NoError(t, err)
	fields := map[string]string{}
	for line := range strings.Lines(string(text)) {
		name, value, found := strings.Cut(strings.TrimSpace(line), " ")
		require.True(t, found, "%s: %q", path, line)
		fields[name] = value
	}
	return fields
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// The files of testdata are the output of sntrup761.c of OpenSSH.
func TestKnownAnswers(t *testing.T) {
	paths, err := filepath.Glob("testdata/*.txt")
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			v := readVector(t, path)
			private, ciphertext := unhex(t, v["private"]), unhex(t, v["ciphertext"])

			shared, err := Decapsulate(private, ciphertext)
			require.NoError(t, err)
			assert.Equal(t, v["shared"], hex.EncodeToString(shared))

			at, err := strconv.Atoi(v["changed"])
			require.NoError(t, err)
			ciphertext[at] ^= 1
			rejected, err := Decapsulate(private, ciphertext)
			require.NoError(t, err)
			assert.Equal(t, v["rejected"], hex.EncodeToString(rejected))

			stream := &seeded{seed: v["seed"]}
			gotPublic, gotPrivate, err := GenerateKey(stream)
			require.NoError(t, err)
			assert.Equal(t, v["public"], hex.EncodeToString(gotPublic))
			assert.Equal(t, v["private"], hex.EncodeToString(gotPrivate))
			gotCiphertext, gotShared, err := Encapsulate(stream, gotPublic)
			require.NoError(t, err)
			assert.Equal(t, v["ciphertext"], hex.EncodeToString(gotCiphertext))
			assert.Equal(t, v["shared"], hex.EncodeToString(gotShared))
		})
	}
}
