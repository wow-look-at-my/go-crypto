// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package inflate

// bitReader reads bits, the lowest of each byte first.
type bitReader struct {
	in   []byte
	bits uint64
	n    uint
}

// add puts more bytes after those left.
func (r *bitReader) add(b []byte) {
	r.in = append(append([]byte(nil), r.in...), b...)
}

// fill keeps enough bits for one symbol, when there are as many.
func (r *bitReader) fill() {
	for r.n <= 56 && len(r.in) > 0 {
		r.bits |= uint64(r.in[0]) << r.n
		r.in = r.in[1:]
		r.n += 8
	}
}

// It reports false when there are too few.
func (r *bitReader) take(count uint) (uint32, bool) {
	r.fill()
	if r.n < count {
		return 0, false
	}
	out := uint32(r.bits & (1<<count - 1))
	r.bits >>= count
	r.n -= count
	return out, true
}

// align drops the bits up to the next byte.
func (r *bitReader) align() {
	r.bits >>= r.n % 8
	r.n -= r.n % 8
}

const (
	maxCodeBits  = 15
	fastCodeBits = 9
	maxSymbols   = 288
)

// huffman is a canonical Huffman code.
type huffman struct {
	// count is how many codes have each length, and symbols the symbols in the order of their codes.
	count   [maxCodeBits + 1]int
	symbols [maxSymbols]uint16
	// fast has symbol<<4|length for the codes that fit. Zero is a longer code.
	fast [1 << fastCodeBits]uint16
}

// build makes the code from the length of each symbol's code. It reports whether the lengths make a code.
func (h *huffman) build(lengths []uint8) bool {
	*h = huffman{}
	for _, l := range lengths {
		h.count[l]++
	}
	h.count[0] = 0
	left, used := 1, 0
	for _, count := range h.count[1:] {
		left = left<<1 - count
		used += count
		if left < 0 {
			return false
		}
	}
	// A code with gaps is good only with one symbol of one bit, or with none.
	if left > 0 && used > 0 && (used != 1 || h.count[1] != 1) {
		return false
	}

	var next, code [maxCodeBits + 1]int
	for l := 1; l < maxCodeBits; l++ {
		next[l+1] = next[l] + h.count[l]
		code[l+1] = (code[l] + h.count[l]) << 1
	}
	for symbol, l := range lengths {
		if l == 0 {
			continue
		}
		h.symbols[next[l]] = uint16(symbol)
		next[l]++
		if l <= fastCodeBits {
			// The bits come with the highest of the code first.
			reversed := 0
			for i := range int(l) {
				reversed |= code[l] >> i & 1 << (int(l) - 1 - i)
			}
			for i := reversed; i < len(h.fast); i += 1 << l {
				h.fast[i] = uint16(symbol)<<4 | uint16(l)
			}
		}
		code[l]++
	}
	return true
}

// read takes one symbol from r.
func (h *huffman) read(r *bitReader) (int, error) {
	r.fill()
	if entry := h.fast[r.bits&(1<<fastCodeBits-1)]; entry != 0 && uint(entry&0xf) <= r.n {
		r.take(uint(entry & 0xf))
		return int(entry >> 4), nil
	}
	code, first, index := 0, 0, 0
	for l := uint(1); l <= maxCodeBits; l++ {
		if r.n < l {
			return 0, errMore
		}
		code |= int(r.bits >> (l - 1) & 1)
		count := h.count[l]
		if code-count < first {
			r.take(l)
			return int(h.symbols[index+code-first]), nil
		}
		index += count
		first = (first + count) << 1
		code <<= 1
	}
	return 0, errInflate
}

var fixedLengths, fixedOffsets huffman

func init() {
	lengths := make([]uint8, maxSymbols)
	for i := range lengths {
		switch {
		case i < 144:
			lengths[i] = 8
		case i < 256:
			lengths[i] = 9
		case i < 280:
			lengths[i] = 7
		default:
			lengths[i] = 8
		}
	}
	fixedLengths.build(lengths)
	offsets := make([]uint8, 32)
	for i := range offsets {
		offsets[i] = 5
	}
	fixedOffsets.build(offsets)
}

// codeOrder is the order in which a dynamic block writes the lengths of its length code.
var codeOrder = [19]int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

// dynamic reads the codes of a block that has its own.
func (z *Stream) dynamic() error {
	header, ok := z.bits.take(14)
	if !ok {
		return errMore
	}
	literals, offsets, codes := int(header&31)+257, int(header>>5&31)+1, int(header>>10)+4
	if literals > 286 || offsets > 30 {
		return errInflate
	}
	var order [19]uint8
	for _, i := range codeOrder[:codes] {
		l, ok := z.bits.take(3)
		if !ok {
			return errMore
		}
		order[i] = uint8(l)
	}
	var code huffman
	if !code.build(order[:]) {
		return errInflate
	}
	var lengths [286 + 30]uint8
	for n := 0; n < literals+offsets; {
		symbol, err := code.read(&z.bits)
		if err != nil {
			return err
		}
		if symbol < 16 {
			lengths[n] = uint8(symbol)
			n++
			continue
		}
		repeat := [3]struct {
			least int
			extra uint
		}{{3, 2}, {3, 3}, {11, 7}}[symbol-16]
		extra, ok := z.bits.take(repeat.extra)
		if !ok {
			return errMore
		}
		var value uint8
		if symbol == 16 {
			if n == 0 {
				return errInflate
			}
			value = lengths[n-1]
		}
		times := repeat.least + int(extra)
		if n+times > literals+offsets {
			return errInflate
		}
		for range times {
			lengths[n] = value
			n++
		}
	}
	// A block has to have an end.
	if lengths[endOfBlock] == 0 || !z.lengths.build(lengths[:literals]) || !z.offsets.build(lengths[literals:literals+offsets]) {
		return errInflate
	}
	return nil
}
