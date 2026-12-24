// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"errors"
	"io"
	"sync/atomic"
	"time"
)

// ChannelTimeouts says how long a kind of channel can be idle.
type ChannelTimeouts func(kind string) time.Duration

// channelKinds are the names of ssh_config for the channel types of the protocol.
var channelKinds = map[string]string{
	"auth-agent@openssh.com": "agent-connection", "agent-connect": "agent-connection", "x11": "x11-connection",
	"tun@openssh.com": "tun-connection", "forwarded-streamlocal@openssh.com": "forwarded-streamlocal",
}

// SetChannelTimeouts bounds the channels that open after it. It comes before any other use of the client.
func (c *Client) SetChannelTimeouts(timeouts ChannelTimeouts) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.timeouts = timeouts
	c.lastUse = &atomic.Int64{}
	if timeouts("global") > 0 {
		c.lastUse.Store(int64(time.Since(epoch)))
	}
}

// epoch is a time every idle time counts from. A new wall clock does not move it.
var epoch = time.Now()

// OpenChannel opens a channel, as Conn does.
func (c *Client) OpenChannel(name string, data []byte) (Channel, <-chan *Request, error) {
	channel, requests, err := c.Conn.OpenChannel(name, data)
	if err != nil {
		return nil, nil, err
	}
	return c.timed(name, channel), requests, nil
}

// timed closes the channel after its idle time.
func (c *Client) timed(name string, channel Channel) Channel {
	if c.timeouts == nil {
		return channel
	}
	kind := name
	if known, ok := channelKinds[name]; ok {
		kind = known
	}
	alone, together := c.timeouts(kind), c.timeouts("global")
	if alone <= 0 && together <= 0 {
		return channel
	}
	t := &timedChannel{Channel: channel, all: c.lastUse, over: make(chan struct{})}
	t.used()
	go t.watch(alone, together)
	return t
}

// timedChannel notes when data last went through it.
type timedChannel struct {
	Channel
	last atomic.Int64
	// all is the last use of any channel of the connection.
	all    *atomic.Int64
	closed atomic.Bool
	over   chan struct{}
}

func (t *timedChannel) used() {
	now := int64(time.Since(epoch))
	t.last.Store(now)
	t.all.Store(now)
}

// left is the time until a last use is too old, or a long time where there is no limit.
func left(last *atomic.Int64, limit time.Duration) time.Duration {
	if limit <= 0 {
		return time.Hour
	}
	return limit - (time.Since(epoch) - time.Duration(last.Load()))
}

func (t *timedChannel) watch(alone, together time.Duration) {
	for {
		rest := min(left(&t.last, alone), left(t.all, together))
		if rest <= 0 {
			t.Close()
			return
		}
		select {
		case <-time.After(rest):
		case <-t.over:
			return
		}
	}
}

func (t *timedChannel) Read(b []byte) (int, error) {
	n, err := t.Channel.Read(b)
	if n > 0 {
		t.used()
	}
	// The host can end its half and leave the channel open, so only another error ends the time.
	if err != nil && !errors.Is(err, io.EOF) {
		t.end()
	}
	return n, err
}

func (t *timedChannel) Write(b []byte) (int, error) {
	n, err := t.Channel.Write(b)
	if n > 0 {
		t.used()
	}
	return n, err
}

func (t *timedChannel) Stderr() io.ReadWriter { return timedErrors{t} }

func (t *timedChannel) Close() error {
	t.end()
	return t.Channel.Close()
}

// ClosedByPeer implements [ChannelCloseMetadata].
func (t *timedChannel) ClosedByPeer() bool {
	with, ok := t.Channel.(ChannelCloseMetadata)
	return ok && with.ClosedByPeer()
}

func (t *timedChannel) end() {
	if t.closed.CompareAndSwap(false, true) {
		close(t.over)
	}
}

// timedErrors is the error stream of a timedChannel.
type timedErrors struct{ t *timedChannel }

func (e timedErrors) Read(b []byte) (int, error) {
	n, err := e.t.Channel.Stderr().Read(b)
	if n > 0 {
		e.t.used()
	}
	return n, err
}

func (e timedErrors) Write(b []byte) (int, error) { return e.t.Channel.Stderr().Write(b) }

// timedNewChannel is a channel of the host that is not accepted yet.
type timedNewChannel struct {
	NewChannel
	client *Client
}

func (n *timedNewChannel) Accept() (Channel, <-chan *Request, error) {
	channel, requests, err := n.NewChannel.Accept()
	if err != nil {
		return nil, nil, err
	}
	return n.client.timed(n.ChannelType(), channel), requests, nil
}
