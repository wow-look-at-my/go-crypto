// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnOldHostGetsAPortFromTheClient(t *testing.T) {
	address := echoServer(t, func(c *ServerConfig) {
		c.NoClientAuth, c.ServerVersion = true, "SSH-2.0-OpenSSH_5.9"
	})
	client := dialPeer(t, address, peerConfig())
	listener, err := client.ListenTCP(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	assert.NotZero(t, listener.Addr().(*net.TCPAddr).Port)
	_, err = client.ListenUnix("/no/such/place")
	assert.ErrorContains(t, err, "denied by peer")

	assert.False(t, isBrokenOpenSSHVersion("SSH-2.0-OpenSSH_6.0"))
	assert.False(t, isBrokenOpenSSHVersion("SSH-2.0-other"))
}

// lockedConn lets many goroutines write.
type lockedConn struct {
	packetConn
	mu sync.Mutex
}

func (l *lockedConn) writePacket(packet []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.packetConn.writePacket(packet)
}

// hostChannel is a host that opens channels and sends other messages, with the package's own mux.
func hostChannel(t *testing.T, act func(m *mux) error) *Client {
	t.Helper()
	address := newPeer(t, nil, func(p *peer) error {
		if err := p.welcome(); err != nil {
			return err
		}
		m := newMux(&lockedConn{packetConn: p.transport})
		if err := act(m); err != nil {
			return err
		}
		_ = m.Wait()
		return nil
	})
	return dialPeer(t, address, peerConfig())
}

func TestAHostOpensChannels(t *testing.T) {
	answers := make(chan string, 10)
	ready := make(chan struct{})
	client := hostChannel(t, func(m *mux) error {
		go func() {
			// The client has to be ready for the channels first.
			<-ready
			for _, one := range []struct {
				kind  string
				extra any
			}{
				{"agent", struct{ X string }{"extra"}},
				{"unheard-of", struct{ X string }{}},
				{"forwarded-tcpip", struct{ X uint32 }{}},
				{"forwarded-tcpip", forwardedTCPPayload{"127.0.0.1", 1, "127.0.0.1", 99999}},
				{"forwarded-tcpip", forwardedTCPPayload{"127.0.0.1", 1, "nobody", 1}},
				{"forwarded-tcpip", forwardedTCPPayload{"127.0.0.1", 1, "127.0.0.1", 1}},
				{"forwarded-streamlocal@openssh.com", struct{ X uint32 }{}},
				{"forwarded-streamlocal@openssh.com", forwardedStreamLocalPayload{SocketPath: "/nobody"}},
			} {
				channel, _, err := m.OpenChannel(one.kind, Marshal(one.extra))
				if err != nil {
					answers <- err.Error()
					continue
				}
				got, _ := io.ReadAll(channel)
				stderr, _ := io.ReadAll(channel.Stderr())
				answers <- string(got) + string(stderr)
			}
		}()
		return nil
	})
	client.handleForwardsOnce.Do(client.handleForwards)
	agents := client.HandleChannelOpen("agent")
	assert.Nil(t, client.HandleChannelOpen("agent"))
	close(ready)

	one := <-agents
	assert.Equal(t, "agent", one.ChannelType())
	assert.Equal(t, Marshal(struct{ X string }{"extra"}), one.ExtraData())
	// Nothing works on a channel that nobody accepted.
	early := one.(*channel)
	_, err := early.Read(nil)
	assert.ErrorIs(t, err, errUndecided)
	_, err = early.Write(nil)
	assert.ErrorIs(t, err, errUndecided)
	_, err = early.SendRequest("x", false, nil)
	assert.ErrorIs(t, err, errUndecided)
	assert.ErrorIs(t, early.CloseWrite(), errUndecided)
	assert.ErrorIs(t, early.Close(), errUndecided)
	assert.ErrorIs(t, early.ackRequest(true), errUndecided)
	assert.Nil(t, early.Stderr())

	accepted, requests, err := one.Accept()
	require.NoError(t, err)
	go DiscardRequests(requests)
	_, _, err = one.Accept()
	assert.ErrorIs(t, err, errDecidedAlready)
	assert.ErrorIs(t, one.Reject(Prohibited, ""), errDecidedAlready)
	_, err = accepted.Stderr().Write([]byte(" and err"))
	require.NoError(t, err)
	_, err = accepted.Write([]byte("out"))
	require.NoError(t, err)
	// This stream has no reader anywhere. Its data goes, and the channel lives.
	_, err = early.WriteExtended(make([]byte, 5000), 7)
	require.NoError(t, err)
	_, err = early.ReadExtended(nil, 7)
	assert.Error(t, err)
	require.NoError(t, accepted.CloseWrite())
	_, err = accepted.Write([]byte("more"))
	assert.ErrorIs(t, err, io.EOF)

	for _, want := range []string{
		"out and err", "unknown channel type: unheard-of", "could not parse forwarded-tcpip", "port number out of range",
		"cannot parse IP address", "no forward for address", "could not parse forwarded-streamlocal", "no forward for address",
	} {
		select {
		case got := <-answers:
			assert.True(t, strings.Contains(got, want), "got %q, not %q", got, want)
		case <-time.After(10 * time.Second):
			require.Fail(t, "the host got no answer", want)
		}
	}
	require.NoError(t, accepted.Close())
	client.Close()
}
