// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// echoOn sends back all that comes to a listener.
func echoOn(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}()
	}
}

// talk sends a line and reads it back.
func talk(t *testing.T, conn net.Conn) {
	t.Helper()
	defer conn.Close()
	_, err := io.WriteString(conn, "hello there")
	require.NoError(t, err)
	got := make([]byte, len("hello there"))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	assert.Equal(t, "hello there", string(got))
}

func TestAClientDialsFromTheHost(t *testing.T) {
	s := sshtest.Start(t)
	client := dialSSHD(t, s, sshdConfig(t, s))
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcp.Close()
	go echoOn(tcp)
	unix, err := net.Listen("unix", filepath.Join(s.Dir, "echo"))
	require.NoError(t, err)
	defer unix.Close()
	go echoOn(unix)

	conn, err := client.DialContext(t.Context(), "tcp", tcp.Addr().String())
	require.NoError(t, err)
	assert.Error(t, conn.SetDeadline(time.Now()))
	assert.Error(t, conn.SetReadDeadline(time.Now()))
	assert.Error(t, conn.SetWriteDeadline(time.Now()))
	talk(t, conn)
	conn, err = client.DialTCP("tcp", nil, tcp.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	assert.Equal(t, tcp.Addr(), conn.RemoteAddr())
	talk(t, conn)
	conn, err = client.Dial("unix", unix.Addr().String())
	require.NoError(t, err)
	assert.Equal(t, "@", conn.LocalAddr().String())
	talk(t, conn)

	for _, bad := range [][2]string{{"tcp", "nowhere"}, {"tcp", "here:99999"}, {"udp", "here:1"}, {"unix", "/no/such/socket"}} {
		_, err := client.Dial(bad[0], bad[1])
		assert.Error(t, err, "%v", bad)
	}
	port := tcp.Addr().(*net.TCPAddr)
	tcp.Close()
	_, err = client.DialTCP("tcp", nil, port)
	var refused *OpenChannelError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, ConnectionFailed, refused.Reason)

	over, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = client.DialContext(over, "tcp", port.String())
	assert.ErrorIs(t, err, context.Canceled)
}

func TestAClientListensOnTheHost(t *testing.T) {
	s := sshtest.Start(t)
	client := dialSSHD(t, s, sshdConfig(t, s))
	socket := filepath.Join(s.Dir, "listener")
	for _, where := range [][2]string{{"tcp", "127.0.0.1:0"}, {"tcp", "localhost:0"}, {"unix", socket}} {
		listener, err := client.Listen(where[0], where[1])
		require.NoError(t, err)
		go echoOn(listener)
		address := listener.Addr().String()
		if where[1] == "localhost:0" {
			// The host looked up the name, so this side does not know the address.
			_, port, _ := net.SplitHostPort(address)
			address = "127.0.0.1:" + port
		}
		conn, err := net.Dial(where[0], address)
		require.NoError(t, err)
		talk(t, conn)
		require.NoError(t, listener.Close())
		assert.Error(t, listener.Close(), "the host still knew the listener")
		_, err = listener.Accept()
		assert.ErrorIs(t, err, io.EOF)
	}
	listener, err := client.ListenTCP(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	client.Close()
	_, err = listener.Accept()
	assert.ErrorIs(t, err, io.EOF, "the listener outlived its connection")

	for _, bad := range [][2]string{{"tcp", "nowhere"}, {"tcp", "here:x"}, {"udp", "here:1"}, {"tcp", "127.0.0.1:0"}, {"unix", socket}} {
		_, err := client.Listen(bad[0], bad[1])
		assert.Error(t, err, "%v", bad)
	}
	_, open := <-client.HandleChannelOpen("anything")
	assert.False(t, open)
	_, _, err = client.OpenChannel("session", nil)
	assert.Error(t, err)
	assert.Error(t, client.Wait())
}

func TestAnOldHostGetsAPortFromTheClient(t *testing.T) {
	address := cryptoServer(t, func(c *ServerConfig) {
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
				{forwardedTCP, struct{ X uint32 }{}},
				{forwardedTCP, forwardedTCPPayload{"127.0.0.1", 1, "127.0.0.1", 99999}},
				{forwardedTCP, forwardedTCPPayload{"127.0.0.1", 1, "nobody", 1}},
				{forwardedTCP, forwardedTCPPayload{"127.0.0.1", 1, "127.0.0.1", 1}},
				{forwardedUnix, struct{ X uint32 }{}},
				{forwardedUnix, forwardedStreamLocalPayload{SocketPath: "/nobody"}},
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
