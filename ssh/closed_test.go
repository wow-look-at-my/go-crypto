// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAChannelSaysWhoEndedIt(t *testing.T) {
	for name, lost := range map[string]bool{"closed by the server": false, "with the connection": true} {
		for _, timed := range []bool{false, true} {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { listener.Close() })
			config := &ServerConfig{NoClientAuth: true}
			config.AddHostKey(testSigners["ed25519"])
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				_, channels, requests, err := NewServerConn(conn, config)
				if !assert.NoError(t, err) {
					return
				}
				go DiscardRequests(requests)
				for one := range channels {
					channel, requests, err := one.Accept()
					if !assert.NoError(t, err) {
						return
					}
					go DiscardRequests(requests)
					_, _ = channel.Write([]byte("all of it"))
					if lost {
						_ = conn.(*net.TCPConn).CloseWrite()
					} else {
						channel.Close()
					}
				}
			}()
			client := dialPeer(t, listener.Addr().String(), peerConfig())
			if timed {
				client.SetChannelTimeouts(limits(map[string]time.Duration{"session": time.Minute}))
			}
			channel, requests, err := client.OpenChannel("session", nil)
			require.NoError(t, err)
			got, err := io.ReadAll(channel)
			require.NoError(t, err)
			assert.Equal(t, "all of it", string(got))
			assert.Equal(t, timed, isTimed(channel))
			DiscardRequests(requests)
			assert.Equal(t, !lost, channel.(ChannelCloseMetadata).ClosedByPeer(), "%s, timed: %v", name, timed)
		}
	}
}

func isTimed(channel Channel) bool {
	_, ok := channel.(*timedChannel)
	return ok
}
