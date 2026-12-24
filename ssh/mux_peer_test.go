// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveChannel confirms the first channel of the client and then sends it messages.
func serveChannel(messages ...any) func(p *peer) error {
	return func(p *peer) error {
		if err := p.welcome(); err != nil {
			return err
		}
		var open channelOpenMsg
		if err := p.receive(&open); err != nil {
			return err
		}
		for _, msg := range messages {
			// This side has no new keys either, so its transport reports msgNewKeys after it went out.
			if err := p.send(msg); err != nil && !strings.Contains(err.Error(), "bogus newkeys") {
				return err
			}
		}
		return serveNothing(p)
	}
}

func TestAMessageThatBreaksTheRulesEndsTheConnection(t *testing.T) {
	confirm := &channelOpenConfirmMsg{MyWindow: 1000, MaxPacketSize: 1000}
	data := func(kind byte, more ...byte) []byte { return append([]byte{kind, 0, 0, 0, 0}, more...) }
	for _, test := range []struct {
		messages []any
		err      string
	}{
		{[]any{&channelOpenConfirmMsg{MaxPacketSize: 1}}, "invalid MaxPacketSize"},
		{[]any{confirm, confirm}, "duplicate response"},
		{[]any{&channelOpenFailureMsg{}, &channelOpenFailureMsg{}}, "invalid channel"},
		{[]any{confirm, data(msgChannelData)}, "parse error"},
		{[]any{confirm, data(msgChannelExtendedData, 0, 0, 0, 1)}, "parse error"},
		{[]any{confirm, data(msgChannelData, 0, 1, 0, 0)}, "wrong packet length"},
		{[]any{confirm, data(msgChannelData, 0, 0, 0, 9, 1)}, "wrong packet length"},
		{[]any{confirm, &windowAdjustMsg{AdditionalBytes: 1<<32 - 1}}, "invalid window update"},
		{[]any{confirm, data(msgChannelRequest, 0, 0, 0, 9)}, "unmarshal error"},
		{[]any{confirm, data(msgChannelWindowAdjust, 1)}, "short read"},
		{[]any{&channelCloseMsg{99}}, "unexpected message type"},
		{[]any{[]byte{msgChannelData, 0}}, "parse error"},
		{[]any{[]byte{msgGlobalRequest, 0}}, "unmarshal error"},
		{[]any{[]byte{msgChannelOpen}}, "unmarshal error"},
		{[]any{[]byte{msgPing, 1}}, "bad ping@openssh.com message"},
		{[]any{[]byte{msgKexInit, 1}}, "short read"},
		{[]any{[]byte{msgNewKeys}}, "bogus newkeys"},
		{[]any{&disconnectMsg{Reason: 11, Message: "good night"}}, "good night"},
	} {
		address := newPeer(t, nil, serveChannel(test.messages...))
		client := dialPeer(t, address, peerConfig())
		go func() { _, _, _ = client.OpenChannel("session", nil) }()
		ended := make(chan error, 1)
		go func() { ended <- client.Wait() }()
		select {
		case err := <-ended:
			assert.ErrorContains(t, err, test.err)
		case <-time.After(10 * time.Second):
			require.Fail(t, "the connection still stands", test.err)
		}
	}
}

func TestAHostThatGoesOnAfterAnErrorHoldsNothingUp(t *testing.T) {
	err := failPeer(t, peerConfig(), nil, func(p *peer) error {
		if err := p.welcome(); err != nil {
			return err
		}
		if err := p.send([]byte{msgChannelData, 0}); err != nil {
			return err
		}
		for range 10 * chanSize {
			if err := p.send(&pongMsg{}); err != nil {
				return err
			}
		}
		return serveNothing(p)
	})
	assert.ErrorContains(t, err, "parse error")
}

func TestAMessageThatNobodyWaitsForIsDropped(t *testing.T) {
	answered := make(chan struct{})
	address := newPeer(t, nil, func(p *peer) error {
		if err := p.welcome(); err != nil {
			return err
		}
		for _, msg := range []any{
			&globalRequestSuccessMsg{[]byte("too early")}, &globalRequestFailureMsg{}, &pongMsg{}, []byte{msgUnimplemented, 0, 0, 0, 1},
			// The client knows no such channel. Only the request that wants an answer gets one.
			&channelRequestMsg{PeersID: 7, Request: "x"}, &channelRequestMsg{PeersID: 7, Request: "x", WantReply: true},
			&channelOpenMsg{ChanType: "x", MaxPacketSize: 1, PeersID: 3},
			&globalRequestMsg{Type: "keepalive@openssh.com", WantReply: true}, &globalRequestMsg{Type: "hello"},
		} {
			if err := p.send(msg); err != nil {
				return err
			}
		}
		var failure channelRequestFailureMsg
		var refused channelOpenFailureMsg
		var no globalRequestFailureMsg
		if err := errors.Join(p.receive(&failure), p.receive(&refused), p.receive(&no)); err != nil {
			return err
		}
		if failure.PeersID != 7 || refused.PeersID != 3 || refused.Reason != ConnectionFailed {
			return fmt.Errorf("the answers are %+v and %+v", failure, refused)
		}
		close(answered)
		return p.serve()
	})
	client := dialPeer(t, address, peerConfig())
	select {
	case <-answered:
	case <-time.After(10 * time.Second):
		require.Fail(t, "the host got no answers")
	}
	ask(t, client, 1000)
	ok, _, err := client.SendRequest("no answer", false, nil)
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestTheHostSaysNoToARequest(t *testing.T) {
	address := newPeer(t, nil, func(p *peer) error {
		if err := p.welcome(); err != nil {
			return err
		}
		var global globalRequestMsg
		if err := errors.Join(p.receive(&global), p.send(&globalRequestFailureMsg{[]byte("why")})); err != nil {
			return err
		}
		var open channelOpenMsg
		if err := errors.Join(p.receive(&open), p.send(&channelOpenConfirmMsg{MyWindow: 10, MaxPacketSize: 100})); err != nil {
			return err
		}
		var request channelRequestMsg
		if err := errors.Join(
			p.receive(&request), p.send(&channelRequestFailureMsg{}),
			p.receive(&request), p.send(&channelRequestSuccessMsg{}),
			p.receive(&request), p.send(&channelRequestMsg{Request: "signal", WantReply: true}),
		); err != nil {
			return err
		}
		var no channelRequestFailureMsg
		if err := errors.Join(p.receive(&no), p.send(&channelCloseMsg{})); err != nil {
			return err
		}
		return serveNothing(p)
	})
	client := dialPeer(t, address, peerConfig())
	ok, why, err := client.SendRequest("please", true, nil)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, "why", string(why))

	channel, requests, err := client.OpenChannel("session", nil)
	require.NoError(t, err)
	go DiscardRequests(requests)
	for _, want := range []bool{false, true} {
		ok, err := channel.SendRequest("env", true, nil)
		require.NoError(t, err)
		assert.Equal(t, want, ok)
	}
	_, err = channel.SendRequest("shell", true, nil)
	assert.Error(t, err, "a channel that closed answered")
	_, err = channel.Write(make([]byte, 100))
	assert.Error(t, err)
}

// serveNothing reads until the client is gone.
func serveNothing(p *peer) error {
	for {
		if _, err := p.readPacket(); err != nil {
			return nil
		}
	}
}

func TestTheHostSpeaksOutOfTurnInTheSignIn(t *testing.T) {
	info := func(count uint32, payload ...byte) *extInfoMsg {
		return &extInfoMsg{NumExtensions: count, Payload: payload}
	}
	pair := append(wireString([]byte(extHostBound)), wireString([]byte("0"))...)
	for _, test := range []struct {
		messages []any
		err      string
	}{
		{[]any{info(0), info(0), info(0)}, "unexpected message type 7"},
		{[]any{info(maxExtensions)}, "parse error"},
		{[]any{info(1, 0, 0)}, "parse error"},
		{[]any{info(1, wireString([]byte("name"))...)}, "parse error"},
		{[]any{info(0), info(1, pair...), &serviceRequestMsg{"x"}}, "unexpected message type 5"},
		{[]any{&pingMsg{}, &pongMsg{}, &serviceAcceptMsg{serviceUserAuth}, &userAuthBannerMsg{Message: "hi", Rest: wireString(nil)}, &serviceAcceptMsg{"x"}}, "unexpected message type 6"},
		{[]any{[]byte{msgUserAuthBanner}}, "unmarshal error"},
		{[]any{&serviceAcceptMsg{serviceUserAuth}, []byte{msgUserAuthFailure, 0}}, "short read"},
	} {
		err := failPeer(t, peerConfig(), nil, func(p *peer) error {
			if err := p.start(); err != nil {
				return err
			}
			for _, msg := range test.messages {
				if err := p.send(msg); err != nil {
					return err
				}
			}
			return serveNothing(p)
		})
		assert.ErrorContains(t, err, test.err)
	}

	// Without a first kexInit there is nothing to say.
	err := failPeer(t, peerConfig(), nil, func(p *peer) error {
		if err := p.swapVersions(); err != nil {
			return err
		}
		if err := p.send(&serviceAcceptMsg{"x"}); err != nil {
			return err
		}
		return serveNothing(p)
	})
	assert.ErrorContains(t, err, "first packet should be msgKexInit")
}

func TestASignInHasALimit(t *testing.T) {
	config := peerConfig()
	config.AuthCallback = func(*ClientAuthContext) (AuthMethod, error) { return Password("again"), nil }
	err := failPeer(t, config, nil, func(p *peer) error {
		if err := p.welcome("password"); err != nil {
			return err
		}
		for {
			if _, err := p.request("password", nil); err != nil {
				return err
			}
			if err := p.send(&userAuthFailureMsg{Methods: []string{"password"}}); err != nil {
				return err
			}
		}
	})
	assert.ErrorContains(t, err, "too many authentication attempts")
}
