// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// limits gives each kind of channel its idle time.
func limits(kinds map[string]time.Duration) ChannelTimeouts {
	return func(kind string) time.Duration { return kinds[kind] }
}

func noAuth(c *ServerConfig) { c.NoClientAuth = true }

func TestAnIdleChannelCloses(t *testing.T) {
	client := dialPeer(t, echoServer(t, noAuth), peerConfig())
	client.SetChannelTimeouts(limits(map[string]time.Duration{"session": 300 * time.Millisecond}))
	session, err := client.NewSession()
	require.NoError(t, err)
	in, err := session.StdinPipe()
	require.NoError(t, err)
	out, err := session.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, session.Start("cat"))

	// Data keeps the channel open for longer than its idle time.
	began := time.Now()
	for time.Since(began) < 600*time.Millisecond {
		_, err := in.Write([]byte("x"))
		require.NoError(t, err)
		_, err = io.ReadFull(out, make([]byte, 1))
		require.NoError(t, err)
		time.Sleep(20 * time.Millisecond)
	}

	idle := time.Now()
	_, err = io.ReadAll(out)
	require.NoError(t, err)
	assert.GreaterOrEqual(t, time.Since(idle), 200*time.Millisecond)
	_, err = in.Write([]byte("x"))
	assert.ErrorIs(t, err, io.EOF)
	echo(t, client, 1000)
}

func TestTheGlobalTimeoutCountsEveryChannel(t *testing.T) {
	client := dialPeer(t, echoServer(t, noAuth), peerConfig())
	client.SetChannelTimeouts(limits(map[string]time.Duration{"global": 300 * time.Millisecond}))
	quiet, requests, err := client.OpenChannel("session", nil)
	require.NoError(t, err)
	go DiscardRequests(requests)
	closed := make(chan time.Time, 1)
	go func() {
		_, _ = io.ReadAll(quiet)
		closed <- time.Now()
	}()

	// Another channel is busy, so the quiet one stays.
	began := time.Now()
	var last time.Time
	for time.Since(began) < 600*time.Millisecond {
		echo(t, client, 10)
		last = time.Now()
	}
	select {
	case at := <-closed:
		assert.Greater(t, at.Sub(last), 100*time.Millisecond, "the channel closed while another was in use")
	case <-time.After(10 * time.Second):
		require.Fail(t, "the quiet channel never closed")
	}
}

func TestAChannelOfTheServerHasATimeoutToo(t *testing.T) {
	ended := make(chan error, 1)
	client := hostChannel(t, func(m *mux) error {
		go func() {
			channel, _, err := m.OpenChannel("x11", nil)
			if err == nil {
				_, err = io.ReadAll(channel)
			}
			ended <- err
		}()
		return nil
	})
	client.SetChannelTimeouts(limits(map[string]time.Duration{"x11-connection": 50 * time.Millisecond}))
	opens := client.HandleChannelOpen("x11")
	select {
	case one := <-opens:
		_, requests, err := one.Accept()
		require.NoError(t, err)
		go DiscardRequests(requests)
		require.NoError(t, <-ended, "the channel did not close")
	case err := <-ended:
		// The channel came before the client was ready for it.
		assert.ErrorContains(t, err, "unknown channel type")
	}
}
