// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEveryCompressionLastsOverKeyExchanges(t *testing.T) {
	for _, name := range []string{InsecureCompressionZlib, CompressionZlibOpenSSH} {
		t.Run(name, func(t *testing.T) {
			address := echoServer(t, func(c *ServerConfig) {
				c.NoClientAuth = true
				c.Compressions = []string{CompressionZlibOpenSSH, InsecureCompressionZlib}
				c.RekeyThreshold = 300_000
			})
			config := peerConfig()
			config.Compressions = []string{name}
			config.RekeyThreshold = 200_000
			client := dialPeer(t, address, config)
			assert.Equal(t, name, keysOf(client).Read.Compression())
			assert.Equal(t, name, keysOf(client).Write.Compression())
			before := keysOf(client)
			for i := range 4 {
				t.Run(strconv.Itoa(i), func(t *testing.T) { echo(t, client, 2*megabyte) })
			}
			assert.NotSame(t, before, keysOf(client), "there was no key exchange")
			stats := client.Conn.(CompressionStatsConnMetadata).CompressionStats()
			assert.Greater(t, stats.ReadPlain, int64(8*megabyte), "the count goes on over a key exchange")
			assert.Greater(t, stats.WrittenPlain, int64(8*megabyte))
			assert.Positive(t, stats.Read)
			assert.Positive(t, stats.Written)
		})
	}
}

func TestOldKeysChange(t *testing.T) {
	config := peerConfig()
	config.RekeyInterval = 50 * time.Millisecond
	client := dialPeer(t, echoServer(t, noAuth), config)
	for range 3 {
		before := keysOf(client)
		require.Eventually(t, func() bool {
			echo(t, client, 1000)
			return keysOf(client) != before
		}, 10*time.Second, 10*time.Millisecond, "the keys never changed")
	}

	// Keys that carry nothing stay, except that each change can leave some packets of its own.
	idle := func() bool {
		before := keysOf(client)
		time.Sleep(4 * config.RekeyInterval)
		return keysOf(client) == before
	}
	assert.Eventually(t, idle, 10*time.Second, time.Millisecond, "an idle connection exchanges keys forever")
}

func TestNoKeyExchangeStartsBeforeTheEndOfTheSignIn(t *testing.T) {
	for _, test := range []struct {
		compat bool
		names  []string
	}{{true, nil}, {false, []string{CompressionZlibOpenSSH, CompressionNone}}} {
		address := newPeer(t, nil, func(p *peer) error {
			if err := p.welcome("password"); err != nil {
				return err
			}
			// Any kexInit of the client would come instead of these.
			for range 3 {
				if _, err := p.request("password", nil); err != nil {
					return err
				}
				if err := p.send(&userAuthFailureMsg{Methods: []string{"password"}}); err != nil {
					return err
				}
			}
			if _, err := p.request("password", nil); err != nil {
				return err
			}
			if err := p.success(); err != nil {
				return err
			}
			// The client can leave in the middle of a key exchange.
			_ = p.serve()
			return nil
		})
		config := peerConfig(RetryableAuthMethod(Password(string(testData(2*int(minRekeyThreshold)))), 4))
		config.OpenSSHCompat, config.Compressions = test.compat, test.names
		config.RekeyThreshold = minRekeyThreshold
		config.RekeyInterval = time.Nanosecond
		client := dialPeer(t, address, config)
		before := keysOf(client)
		askPeer(t, client, 1000)
		require.Eventually(t, func() bool {
			askPeer(t, client, 1000)
			return keysOf(client) != before
		}, 10*time.Second, time.Millisecond, "the keys never changed")
	}
}
