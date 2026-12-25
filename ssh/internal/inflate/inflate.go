// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package inflate expands a zlib stream that arrives in pieces, as RFC 4253,
// section 6.2 has it.
package inflate

import (
	"errors"
	"io"
	"iter"

	"github.com/klauspost/compress/flate"
)

var errInflate = errors.New("inflate: invalid compressed data")

// Stream is one zlib stream. The zero value is ready for use.
//
// OpenSSH ends the data of each packet with a partial flush. The reader of
// flate cannot go on after the end of its input, so it runs as a coroutine that
// waits there for the next piece.
type Stream struct {
	in    []byte
	out   []byte
	limit int
	err   error
	wait  func(error) bool
	next  func() (error, bool)
	stop  func()
}

// Expand returns the data that a stream holds after another piece of it, down
// to the end of the last whole block. It is an error when that is more than
// limit bytes. The next call can overwrite the data.
func (z *Stream) Expand(piece []byte, limit int) ([]byte, error) {
	if z.next == nil && z.err == nil {
		z.next, z.stop = iter.Pull(z.run)
	}
	z.in, z.out, z.limit = piece, z.out[:0], limit
	if z.err == nil {
		z.err, _ = z.next()
	}
	if z.err != nil {
		z.Close()
		return nil, z.err
	}
	return z.out, nil
}

// Close ends the coroutine. A stream that is closed expands nothing more.
func (z *Stream) Close() {
	if z.err == nil {
		z.err = errors.New("inflate: the stream is closed")
	}
	if z.stop != nil {
		z.stop()
	}
}

func (z *Stream) run(yield func(error) bool) {
	z.wait = yield
	if err := z.expand(); err != nil {
		yield(err)
	}
}

func (z *Stream) expand() error {
	method, _ := z.ReadByte()
	flags, err := z.ReadByte()
	if err != nil {
		return err
	}
	// The method is deflate with no preset dictionary.
	if (int(method)<<8|int(flags))%31 != 0 || method&0xf != 8 || method>>4 > 7 || flags&0x20 != 0 {
		return errInflate
	}
	blocks := flate.NewReaderOpts(z, flate.WithPartialBlock())
	buffer := make([]byte, 32*1024)
	for {
		n, err := blocks.Read(buffer)
		z.out = append(z.out, buffer[:n]...)
		switch {
		case len(z.out) > z.limit:
			return errors.New("inflate: too much data in one piece")
		case err == io.EOF:
			return errors.New("inflate: compressed data after its end")
		case err != nil:
			return errors.Join(errInflate, err)
		}
	}
}

// ReadByte is the input of the coroutine.
func (z *Stream) ReadByte() (byte, error) {
	for len(z.in) == 0 {
		if !z.wait(nil) {
			return 0, io.ErrClosedPipe
		}
	}
	b := z.in[0]
	z.in = z.in[1:]
	return b, nil
}

func (z *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b, err := z.ReadByte()
	if err != nil {
		return 0, err
	}
	p[0] = b
	n := copy(p[1:], z.in)
	z.in = z.in[n:]
	return n + 1, nil
}
