// Copyright The Go Authors. All rights reserved. Use of this source code is
// governed by a BSD-style license that can be found in the LICENSE file.

// compress.go holds zlibLevel.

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

// compressionStats counts the bytes before and after the compression.
type compressionStats struct{ in, inPlain, out, outPlain atomic.Int64 }

// CompressionStats says how many bytes a connection compressed so far, for each
// direction. All are zero without compression.
type CompressionStats struct {
	Read, ReadPlain       int64
	Written, WrittenPlain int64
}

// CompressionStatsConnMetadata is a ConnMetadata that knows the
// [CompressionStats] of its connection.
type CompressionStatsConnMetadata interface {
	ConnMetadata
	CompressionStats() CompressionStats
}

func (c *connection) CompressionStats() CompressionStats {
	keys, ok := c.transport.(*handshakeTransport)
	if !ok {
		return CompressionStats{}
	}
	t, ok := keys.conn.(*transport)
	if !ok {
		return CompressionStats{}
	}
	return CompressionStats{t.compressed.in.Load(), t.compressed.inPlain.Load(), t.compressed.out.Load(), t.compressed.outPlain.Load()}
}

// A compressedCipher compresses the payloads of a packetCipher until the next key change.
type compressedCipher struct {
	packetCipher

	// authenticated is nil for a compression that starts at once. Otherwise the compression starts once it is set.
	authenticated *atomic.Bool

	stats   *compressionStats
	out     bytes.Buffer
	deflate *zlib.Writer
	inflate inflate.Stream
}

// newCompressedCipher adds the negotiated compression to c.
func newCompressedCipher(c packetCipher, compression string, authenticated *atomic.Bool, stats *compressionStats) packetCipher {
	switch compression {
	case InsecureCompressionZlib:
		return &compressedCipher{packetCipher: c, stats: stats}
	case CompressionZlibOpenSSH:
		return &compressedCipher{packetCipher: c, stats: stats, authenticated: authenticated}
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
	c.stats.outPlain.Add(int64(len(packet)))
	c.stats.out.Add(int64(c.out.Len()))
	return c.packetCipher.writeCipherPacket(seqnum, w, rand, c.out.Bytes())
}

func (c *compressedCipher) readCipherPacket(seqnum uint32, r io.Reader) ([]byte, error) {
	packet, err := c.packetCipher.readCipherPacket(seqnum, r)
	if err != nil || !c.started() {
		return packet, err
	}
	c.stats.in.Add(int64(len(packet)))
	plain, err := c.inflate.Expand(packet, maxPacket)
	c.stats.inPlain.Add(int64(len(plain)))
	return plain, err
}
