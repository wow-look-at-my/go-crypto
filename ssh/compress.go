// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"compress/zlib"
	"io"
	"sync/atomic"

	"golang.org/x/crypto/ssh/internal/inflate"
)

// zlibLevel is the compression level that OpenSSH uses.
const zlibLevel = 6

// A compressedCipher compresses the payloads of a packetCipher until the next key change.
type compressedCipher struct {
	packetCipher

	// authenticated is nil for a compression that starts at once. Otherwise the compression starts once it is set.
	authenticated *atomic.Bool

	out     bytes.Buffer
	deflate *zlib.Writer
	inflate inflate.Stream
}

// newCompressedCipher adds the negotiated compression to c.
func newCompressedCipher(c packetCipher, compression string, authenticated *atomic.Bool) packetCipher {
	switch compression {
	case InsecureCompressionZlib:
		return &compressedCipher{packetCipher: c}
	case CompressionZlibOpenSSH:
		return &compressedCipher{packetCipher: c, authenticated: authenticated}
	default:
		return c
	}
}

func (c *compressedCipher) started() bool {
	return c.authenticated == nil || c.authenticated.Load()
}

func (c *compressedCipher) writeCipherPacket(seqnum uint32, w io.Writer, rand io.Reader, packet []byte) error {
	// The message that ends the user authentication is still not compressed.
	last := c.authenticated != nil && len(packet) > 0 && packet[0] == msgUserAuthSuccess
	if !c.started() || last {
		return c.packetCipher.writeCipherPacket(seqnum, w, rand, packet)
	}

	c.out.Reset()
	if c.deflate == nil {
		var err error
		if c.deflate, err = zlib.NewWriterLevel(&c.out, zlibLevel); err != nil {
			return err
		}
	}
	if _, err := c.deflate.Write(packet); err != nil {
		return err
	}
	if err := c.deflate.Flush(); err != nil {
		return err
	}
	return c.packetCipher.writeCipherPacket(seqnum, w, rand, c.out.Bytes())
}

func (c *compressedCipher) readCipherPacket(seqnum uint32, r io.Reader) ([]byte, error) {
	packet, err := c.packetCipher.readCipherPacket(seqnum, r)
	if err != nil || !c.started() {
		return packet, err
	}
	return c.inflate.Expand(packet, maxPacket)
}
