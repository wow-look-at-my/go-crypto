// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package test

import (
	"bytes"
	"crypto/rand"
	"net"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const megabyte = 1 << 20

// newServerWith returns a server whose lines come before those of the default.
func newServerWith(t *testing.T, lines ...string) *server {
	return newServerForConfig(t, "Extra", map[string]string{"Extra": strings.Join(lines, "\n")})
}

func dialServer(t *testing.T, s *server, config *ssh.ClientConfig) *ssh.Client {
	t.Helper()
	client := s.Dial(config)
	t.Cleanup(func() { client.Close() })
	return client
}

func algorithmsOf(client *ssh.Client) ssh.NegotiatedAlgorithms {
	return client.Conn.(ssh.HandshakeMetadata).Algorithms()
}

// echo sends data through cat on the server and compares what comes back.
func echo(t *testing.T, client *ssh.Client, size int) {
	t.Helper()
	data := bytes.Repeat([]byte("the quick brown fox "), size/40+1)[:size/2]
	noise := make([]byte, size-len(data))
	_, _ = rand.Read(noise)
	data = append(data, noise...)

	session, err := client.NewSession()
	require.NoError(t, err)
	defer session.Close()
	session.Stdin = bytes.NewReader(data)
	got, err := session.Output("cat")
	require.NoError(t, err)
	require.True(t, bytes.Equal(data, got), "sent %d bytes and got %d others", len(data), len(got))
}

// keyChanges counts the key exchanges that the server finished.
func (s *server) keyChanges() int {
	return strings.Count(s.log.String(), "SSH2_MSG_NEWKEYS received")
}

// installed lists what the installed ssh(1) can do.
func installed(t *testing.T, what string) []string {
	t.Helper()
	out, err := exec.Command("ssh", "-Q", what).Output()
	require.NoError(t, err)
	return strings.Fields(string(out))
}

func TestEveryKeyExchangeOfTheInstalledSSHWorks(t *testing.T) {
	known := slices.Concat(ssh.SupportedAlgorithms().KeyExchanges, ssh.InsecureAlgorithms().KeyExchanges)
	// The first name that curve25519-sha256 had.
	known = append(known, "curve25519-sha256@libssh.org")
	for _, name := range installed(t, "kex") {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, known, name)
			config := clientConfig()
			config.KeyExchanges = []string{name}
			client := dialServer(t, newServerWith(t, "KexAlgorithms "+name), config)
			assert.Equal(t, name, algorithmsOf(client).KeyExchange)
			echo(t, client, megabyte)
		})
	}
}

func TestEveryCipherOfTheInstalledSSHWorks(t *testing.T) {
	known := slices.Concat(ssh.SupportedAlgorithms().Ciphers, ssh.InsecureAlgorithms().Ciphers)
	for _, name := range installed(t, "cipher") {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, known, name)
			config := clientConfig()
			config.Ciphers = []string{name}
			client := dialServer(t, newServerWith(t, "Ciphers "+name), config)
			assert.Equal(t, name, algorithmsOf(client).Read.Cipher)
			assert.Equal(t, name, algorithmsOf(client).Write.Cipher)
			echo(t, client, megabyte)
		})
	}
}

func TestEveryMACOfTheInstalledSSHWorks(t *testing.T) {
	known := slices.Concat(ssh.SupportedAlgorithms().MACs, ssh.InsecureAlgorithms().MACs)
	ciphers := []string{ssh.CipherAES128CTR, ssh.InsecureCipherAES256CBC, ssh.InsecureCipherTripleDESCBC}
	for _, name := range installed(t, "mac") {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, known, name)
			s := newServerWith(t, "MACs "+name, "Ciphers "+strings.Join(ciphers, ","))
			for _, cipher := range ciphers {
				config := clientConfig()
				config.Ciphers, config.MACs = []string{cipher}, []string{name}
				client := dialServer(t, s, config)
				assert.Equal(t, name, algorithmsOf(client).Read.MAC)
				assert.Equal(t, name, algorithmsOf(client).Write.MAC)
				echo(t, client, megabyte)
			}
		})
	}
}

func TestCompressionLastsOverKeyExchanges(t *testing.T) {
	s := newServerWith(t, "Compression yes")
	config := clientConfig()
	config.Compressions = []string{ssh.CompressionZlibOpenSSH}
	config.RekeyThreshold = 100_000
	client := dialServer(t, s, config)
	assert.Equal(t, ssh.CompressionZlibOpenSSH, algorithmsOf(client).Read.Compression())
	assert.Equal(t, ssh.CompressionZlibOpenSSH, algorithmsOf(client).Write.Compression())
	echo(t, client, 2*megabyte)
	assert.Greater(t, s.keyChanges(), 1, "the client asked for no key exchange")

	s = newServerWith(t, "Compression yes", "RekeyLimit 200K")
	config = clientConfig()
	config.Compressions = []string{ssh.CompressionZlibOpenSSH, ssh.CompressionNone}
	client = dialServer(t, s, config)
	echo(t, client, 2*megabyte)
	assert.Greater(t, s.keyChanges(), 1, "the server asked for no key exchange")
}

func TestManySessionsLastOverKeyExchanges(t *testing.T) {
	config := clientConfig()
	config.Compressions = []string{ssh.CompressionZlibOpenSSH}
	config.RekeyThreshold = 200_000
	config.RekeyInterval = 20 * time.Millisecond
	client := dialServer(t, newServerWith(t, "Compression yes", "MaxSessions 20"), config)
	t.Run("sessions", func(t *testing.T) {
		for i := range 8 {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				echo(t, client, megabyte)
			})
		}
	})
}

func TestKeysThatAreOldChange(t *testing.T) {
	s := newServer(t)
	config := clientConfig()
	config.RekeyInterval = 50 * time.Millisecond
	client := dialServer(t, s, config)
	require.Eventually(t, func() bool {
		echo(t, client, 1000)
		return s.keyChanges() > 3
	}, 20*time.Second, 10*time.Millisecond, "the keys never changed")
}

func TestASmallThresholdLetsDataThrough(t *testing.T) {
	config := clientConfig()
	config.OpenSSHCompat = true
	config.RekeyThreshold = 1
	config.KeyExchanges = []string{ssh.KeyExchangeCurve25519}
	echo(t, dialServer(t, newServer(t), config), 100_000)
}

func TestASignatureNamesTheHostKey(t *testing.T) {
	for _, test := range []struct {
		binding ssh.HostBound
		bound   bool
	}{{ssh.HostBoundAuto, true}, {ssh.HostBoundAlways, true}, {ssh.HostBoundNever, false}} {
		s := newServer(t)
		config := clientConfig()
		config.PublicKeyBinding = test.binding
		echo(t, dialServer(t, s, config), 1000)
		bound := strings.Contains(s.log.String(), "method publickey-hostbound-v00@openssh.com")
		assert.Equal(t, test.bound, bound, "binding %d", test.binding)
	}
}

func TestAConnectionKnowsItsHandshake(t *testing.T) {
	config := clientConfig()
	config.OpenSSHCompat = true
	config.RekeyThreshold = 50_000
	var seen ssh.PublicKey
	check := config.HostKeyCallback
	config.HostKeyCallback = ssh.HostKeyCallback(func(host string, remote net.Addr, key ssh.PublicKey) error {
		seen = key
		return check(host, remote, key)
	})
	client := dialServer(t, newServer(t), config)
	echo(t, client, megabyte)

	metadata := client.Conn.(ssh.HandshakeMetadata)
	require.Equal(t, seen.Marshal(), metadata.HostKey().Marshal())
	signature := new(ssh.Signature)
	require.NoError(t, ssh.Unmarshal(metadata.HostKeySignature(), signature))
	assert.NoError(t, seen.Verify(metadata.SessionID(), signature), "the signature is not of the first key exchange")

	// A ping gets a pong, which the connection takes in silence.
	require.NoError(t, client.Ping([]byte("hello")))
	echo(t, client, 1000)
}
