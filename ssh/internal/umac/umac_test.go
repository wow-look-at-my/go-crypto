// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package umac

import (
	"encoding/hex"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rfcKey   = "abcdefghijklmnop"
	rfcNonce = "bcdefghi"
)

func mustNew(t *testing.T, key []byte, size int) *MAC {
	t.Helper()
	m, err := New(key, size)
	require.NoError(t, err)
	return m
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(text)
	require.NoError(t, err)
	return data
}

// rows returns the fields of each line of a file in testdata. The first line names the fields.
func rows(t *testing.T, name string) [][]string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.Greater(t, len(lines), 1)
	fields := len(strings.Fields(lines[0])) - 1
	var out [][]string
	for _, line := range lines[1:] {
		row := strings.Fields(line)
		require.Len(t, row, fields)
		out = append(out, row)
	}
	return out
}

func number(t *testing.T, text string) int {
	t.Helper()
	n, err := strconv.Atoi(text)
	require.NoError(t, err)
	return n
}

func TestNewRejects(t *testing.T) {
	for _, size := range []int{0, 15, 17, 32} {
		_, err := New(make([]byte, size), 8)
		assert.ErrorContains(t, err, "key", "a key of %d bytes", size)
	}
	for _, size := range []int{0, 4, 12, 32} {
		_, err := New(make([]byte, keySize), size)
		assert.ErrorContains(t, err, "tag size", "a tag of %d bytes", size)
	}
}

// The RFC has tags up to UMAC-96, which is the start of UMAC-128. The rest is from the C code.
func TestRFC4418(t *testing.T) {
	cases := []struct {
		text  string
		count int
		tag64 string
		tag96 string
		rest  string
	}{
		{"", 0, "6E155FAD26900BE1", "32FEDB100C79AD58F07FF764", "3CC60465"},
		{"a", 3, "44B5CB542F220104", "185E4FE905CBA7BD85E4C2DC", "3D117D8D"},
		{"a", 1 << 10, "26BF2F5D60118BD9", "7A54ABE04AF82D60FB298C3C", "BD195BCB"},
		{"a", 1 << 15, "27F8EF643B0D118D", "7B136BD911E4B734286EF2BE", "501F2C3C"},
		{"a", 1 << 20, "A4477E87E9F55853", "F8ACFA3AC31CFEEA047F7B11", "5B03BEF5"},
		{"abc", 1, "D4D7B9F6BD4FBFCF", "883C3D4B97A61976FFCF2323", "08CBA5A5"},
		{"abc", 500, "D4CF26DDEFD5C01A", "8824A260C53C66A36C9260A6", "2CB83AA1"},
	}
	nonce := [8]byte([]byte(rfcNonce))
	short, long := mustNew(t, []byte(rfcKey), 8), mustNew(t, []byte(rfcKey), 16)
	for _, c := range cases {
		message := []byte(strings.Repeat(c.text, c.count))
		assert.Equal(t, unhex(t, c.tag64), short.Sum(nonce, message), "umac-64 of %q * %d", c.text, c.count)
		assert.Equal(t, unhex(t, c.tag96+c.rest), long.Sum(nonce, message), "umac-128 of %q * %d", c.text, c.count)
	}
}

// reference.txt has tags the C code of OpenSSH made. A seed stands for each message.
func TestReference(t *testing.T) {
	macs := map[string]*MAC{}
	seen := map[[2]int]bool{}
	for i, row := range rows(t, "reference.txt") {
		size, key, length := number(t, row[0]), row[1], number(t, row[4])
		if macs[key] == nil {
			macs[key] = mustNew(t, unhex(t, key), size)
		}
		seed, err := strconv.ParseUint(row[3], 16, 64)
		require.NoError(t, err)
		message := make([]byte, length)
		for j := range message {
			seed = seed*6364136223846793005 + 1442695040888963407
			message[j] = byte(seed >> 56)
		}
		tag := macs[key].Sum([8]byte(unhex(t, row[2])), message)
		assert.Equal(t, row[5], hex.EncodeToString(tag), "row %d: size %d, length %d", i, size, length)
		seen[[2]int{size, length}] = true
	}
	for _, length := range []int{0, 1, 31, 32, 33, 1023, 1024, 1025, 32768, 100000, 256 << 10} {
		for _, size := range []int{8, 16} {
			assert.Contains(t, seen, [2]int{size, length}, "no tag of %d bytes for length %d", size, length)
		}
	}
}

// wide.txt has messages whose first block gives one stream a word that mix must split.
func TestReferenceWideWord(t *testing.T) {
	for i, row := range rows(t, "wide.txt") {
		m := mustNew(t, unhex(t, row[1]), number(t, row[0]))
		message := unhex(t, row[4])
		sums := m.nh(message[:blockSize], blockSize)
		assert.Equal(t, uint64(0xffffffff), sums[number(t, row[3])]>>32, "row %d", i)
		tag := m.Sum([8]byte(unhex(t, row[2])), message)
		assert.Equal(t, row[5], hex.EncodeToString(tag), "row %d", i)
	}
}

func TestPoly64(t *testing.T) {
	prime := new(big.Int).SetUint64(p64)
	mod := func(v uint64) *big.Int { return new(big.Int).Mod(new(big.Int).SetUint64(v), prime) }
	words := []uint64{0, 1, 59, 1<<32 - 1, 1 << 32, 1 << 63, p64 - 1, p64, p64 + 1, 1<<64 - 1, 0x0123456789abcdef}
	keys := []uint64{0, 1, 0x01ffffff, 0x01ffffff00000000, 0x01ffffff01ffffff, 0x0094b8dd0137bef8}
	for _, key := range keys {
		for _, cur := range words {
			for _, data := range words {
				if data >= p64 {
					continue // mix splits a word of this size
				}
				want := new(big.Int).Mul(mod(cur), mod(key))
				want.Add(want, mod(data)).Mod(want, prime)
				got := mod(poly64(cur, key, data))
				assert.Zero(t, want.Cmp(got), "poly64(%#x, %#x, %#x)", cur, key, data)
			}
		}
	}
}

func TestSumKeepsMessage(t *testing.T) {
	m := mustNew(t, []byte(rfcKey), 16)
	buffer := []byte(strings.Repeat("a", 4096))
	m.Sum([8]byte{}, buffer[:1500])
	assert.Equal(t, strings.Repeat("a", 4096), string(buffer))
}

func BenchmarkSum(b *testing.B) {
	message := make([]byte, 32<<10)
	for _, size := range []int{8, 16} {
		b.Run(strconv.Itoa(8*size), func(b *testing.B) {
			m, err := New([]byte(rfcKey), size)
			require.NoError(b, err)
			b.SetBytes(int64(len(message)))
			for b.Loop() {
				m.Sum([8]byte{}, message)
			}
		})
	}
}
