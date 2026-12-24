// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// closedConn is a network connection that is over.
type closedConn struct{ net.Conn }

func (closedConn) Close() error              { return nil }
func (closedConn) Read([]byte) (int, error)  { return 0, io.EOF }
func (closedConn) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (closedConn) RemoteAddr() net.Addr      { return nil }

// modes lists each cipher with each MAC it can have.
func modes() []DirectionAlgorithms {
	var out []DirectionAlgorithms
	for _, cipher := range slices.Concat(supported.Ciphers, insecure.Ciphers) {
		if aeadCiphers.Contains(cipher) {
			out = append(out, DirectionAlgorithms{Cipher: cipher})
			continue
		}
		for _, mac := range slices.Concat(supported.MACs, insecure.MACs) {
			out = append(out, DirectionAlgorithms{Cipher: cipher, MAC: mac})
		}
	}
	return out
}

// cipherPair makes a cipher to write with and one to read with.
func cipherPair(t *testing.T, algs DirectionAlgorithms) (write, read packetCipher) {
	t.Helper()
	kex := &kexResult{Hash: crypto.SHA256, H: []byte("hash"), K: []byte("secret"), SessionID: []byte("session")}
	write, err := newPacketCipher(clientKeys, algs, kex)
	require.NoError(t, err)
	read, err = newPacketCipher(clientKeys, algs, kex)
	require.NoError(t, err)
	return write, read
}

func TestAPacketOfEverySizeArrives(t *testing.T) {
	for _, algs := range modes() {
		write, read := cipherPair(t, algs)
		for size := 1; size < 80; size++ {
			packet := testData(size)
			var wire bytes.Buffer
			require.NoError(t, write.writeCipherPacket(uint32(size), &wire, rand.Reader, bytes.Clone(packet)))
			got, err := read.readCipherPacket(uint32(size), &wire)
			require.NoError(t, err, "%v", algs)
			require.Equal(t, packet, got, "%v", algs)
			require.Zero(t, wire.Len(), "%v", algs)
		}
	}
}

func TestABrokenPacketIsAnError(t *testing.T) {
	for _, algs := range modes() {
		write, _ := cipherPair(t, algs)
		var wire bytes.Buffer
		require.NoError(t, write.writeCipherPacket(7, &wire, rand.Reader, testData(40)))
		good := wire.Bytes()

		for size := range good {
			_, read := cipherPair(t, algs)
			_, err := read.readCipherPacket(7, bytes.NewReader(good[:size]))
			require.Error(t, err, "%v took %d of %d bytes", algs, size, len(good))
		}
		for i := range good {
			_, read := cipherPair(t, algs)
			bad := bytes.Clone(good)
			bad[i] ^= 0x81
			_, err := read.readCipherPacket(7, io.MultiReader(bytes.NewReader(bad), io.LimitReader(zeros{}, 2*maxPacket)))
			require.Error(t, err, "%v took a change of byte %d", algs, i)
		}
		// The sequence number is part of what the MAC covers. AES-GCM counts on its own.
		if algs.Cipher != CipherAES128GCM && algs.Cipher != CipherAES256GCM {
			_, read := cipherPair(t, algs)
			_, err := read.readCipherPacket(8, io.MultiReader(bytes.NewReader(good), io.LimitReader(zeros{}, 2*maxPacket)))
			require.Error(t, err, "%v", algs)
		}
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

func TestAPacketThatIsTooLargeIsAnError(t *testing.T) {
	for _, algs := range modes() {
		write, read := cipherPair(t, algs)
		var wire bytes.Buffer
		err := write.writeCipherPacket(0, &wire, rand.Reader, make([]byte, maxPacket+1))
		if err == nil {
			_, err = read.readCipherPacket(0, &wire)
		}
		assert.Error(t, err, "%v", algs)
	}
}

func TestAPacketInTheClearIsCheckedToo(t *testing.T) {
	packet := func(length uint32, padding byte, rest int) []byte {
		out := append(binary.BigEndian.AppendUint32(nil, length), padding)
		return append(out, make([]byte, rest)...)
	}
	for what, bad := range map[string][]byte{
		"nothing":                   nil,
		"a length of zero":          packet(0, 0, 0),
		"only padding":              packet(12, 11, 11),
		"more padding than packet":  packet(12, 200, 11),
		"a huge length":             packet(1<<32-1, 4, 100),
		"a length above the limit":  packet(maxPacket+1, 4, maxPacket+1),
		"less than the length says": packet(100, 4, 20),
	} {
		_, err := newTransport(readOnly{bytes.NewReader(bad)}, rand.Reader).readPacket()
		assert.Error(t, err, what)
	}
}

type readOnly struct{ io.Reader }

func (readOnly) Write(b []byte) (int, error) { return len(b), nil }
func (readOnly) Close() error                { return nil }

func TestTheTransportRefusesWhatIsOutOfPlace(t *testing.T) {
	message := func(payload []byte) io.Reader {
		var wire bytes.Buffer
		out := newTransport(struct {
			io.Reader
			io.WriteCloser
		}{nil, writeOnly{&wire}}, rand.Reader)
		// The writer has no new keys either. It says so after the packet went out.
		if err := out.writePacket(payload); err != nil {
			require.ErrorContains(t, err, "bogus newkeys")
		}
		return &wire
	}
	read := func(payload []byte) error {
		_, err := newTransport(readOnly{message(payload)}, rand.Reader).readPacket()
		return err
	}
	assert.ErrorContains(t, read([]byte{msgNewKeys}), "bogus newkeys")
	assert.ErrorContains(t, read(Marshal(&disconnectMsg{Reason: 2, Message: "go away"})), "go away")
	assert.Error(t, read([]byte{msgDisconnect, 1}))
	assert.ErrorIs(t, read([]byte{msgIgnore}), io.EOF)

	out := newTransport(readOnly{nil}, rand.Reader)
	assert.ErrorContains(t, out.writePacket([]byte{msgNewKeys}), "bogus newkeys")
	assert.ErrorContains(t, out.setStrictMode(), "sequence number")
	kex := &kexResult{Hash: crypto.SHA256}
	algs := DirectionAlgorithms{Cipher: CipherAES128GCM}
	require.NoError(t, out.prepareKeyChange(&NegotiatedAlgorithms{Read: algs, Write: algs}, kex))
	assert.Error(t, out.prepareKeyChange(&NegotiatedAlgorithms{Read: algs, Write: algs}, kex))
	assert.Error(t, out.prepareKeyChange(&NegotiatedAlgorithms{Read: DirectionAlgorithms{Cipher: "rot13"}}, kex))
	_, err := newPacketCipher(clientKeys, DirectionAlgorithms{Cipher: CipherAES128CTR, MAC: "crc"}, kex)
	assert.ErrorContains(t, err, "unsupported MAC")
	_, err = cipherModes[InsecureCipherAES128CBC].create(make([]byte, 16), make([]byte, 16), nil, DirectionAlgorithms{MAC: "crc"})
	assert.ErrorContains(t, err, "unsupported MAC")
}

type writeOnly struct{ io.Writer }

func (writeOnly) Close() error { return nil }

func TestTheVersionLineHasLimits(t *testing.T) {
	version, err := readVersion(strings.NewReader("a notice\r\nSSH-2.0-host some words\r\nmore"))
	require.NoError(t, err)
	assert.Equal(t, "SSH-2.0-host some words", string(version))

	for _, bad := range []string{"", "SSH-2.0-host", strings.Repeat("x", 1000), strings.Repeat("x\n", 2000)} {
		_, err := readVersion(bufio.NewReader(strings.NewReader(bad)))
		assert.Error(t, err)
	}
	config := peerConfig()
	config.ClientVersion = "SSH-2.0-two\nlines"
	_, _, _, err = NewClientConn(closedConn{}, "here", config)
	assert.ErrorContains(t, err, "junk character")
	config.ClientVersion = ""
	_, _, _, err = NewClientConn(closedConn{}, "here", config)
	assert.ErrorIs(t, err, io.ErrClosedPipe)
}

func TestTheDefaultsAreThoseOfOpenSSH(t *testing.T) {
	got := SupportedAlgorithms()
	assert.Equal(t, "mlkem768x25519-sha256,mlkem768nistp256-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,"+
		"curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"+
		"diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"+
		"diffie-hellman-group14-sha256", strings.Join(got.KeyExchanges, ","))
	assert.Equal(t, "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,"+
		"aes128-ctr,aes192-ctr,aes256-ctr", strings.Join(got.Ciphers, ","))
	assert.Equal(t, "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"+
		"hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,"+
		"hmac-sha2-256,hmac-sha2-512,hmac-sha1", strings.Join(got.MACs, ","))
	assert.Equal(t, "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,"+
		"ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,"+
		"sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,"+
		"rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,"+
		"ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,"+
		"rsa-sha2-512,rsa-sha2-256", strings.Join(got.HostKeys, ","))
	assert.Equal(t, "none,zlib@openssh.com", strings.Join(got.Compressions, ","))
}

func TestAConfigIsChecked(t *testing.T) {
	config := &ClientConfig{}
	assert.ErrorContains(t, config.check(), "HostKeyCallback")
	config.HostKeyCallback = InsecureIgnoreHostKey()
	config.Ciphers = []string{"rot13", CipherAES256CTR}
	config.Compressions = []string{"lzma", CompressionZlibOpenSSH}
	config.RekeyThreshold = 1<<64 - 1
	require.NoError(t, config.check())
	assert.Equal(t, []string{CipherAES256CTR}, config.Ciphers)
	assert.Equal(t, []string{CompressionZlibOpenSSH}, config.Compressions)
	assert.Equal(t, SupportedAlgorithms().KeyExchanges, config.KeyExchanges)
	assert.Equal(t, uint64(1<<63-1), config.RekeyThreshold)
	config.HostKeyAlgorithms = []string{"ssh-dss"}
	assert.ErrorContains(t, config.check(), "no supported host key algorithms")

	// A caller that changes a list changes nothing here.
	SupportedAlgorithms().Ciphers[0] = "rot13"
	assert.Equal(t, CipherChaCha20Poly1305, SupportedAlgorithms().Ciphers[0])
	assert.NotNil(t, BannerDisplayStderr())
}

func TestAlgorithmsThatDoNotMeetAreAnError(t *testing.T) {
	for what, change := range map[string]func(*peer){
		"key exchange":                 func(p *peer) { p.init.KexAlgos = []string{"x"} },
		"host key":                     func(p *peer) { p.init.ServerHostKeyAlgos = nil },
		"client to server cipher":      func(p *peer) { p.init.CiphersClientServer = nil },
		"server to client MAC":         func(p *peer) { p.init.CiphersServerClient, p.init.MACsServerClient = []string{CipherAES128CTR}, nil },
		"server to client compression": func(p *peer) { p.init.CompressionServerClient = []string{"lzma"} },
	} {
		err := failPeer(t, peerConfig(), change, (*peer).start)
		var none *AlgorithmNegotiationError
		require.ErrorAs(t, err, &none)
		assert.Equal(t, what, none.What)
	}
}
