// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import "errors"

// authConn is the connection as an AuthMethod sees it. It takes the messages that can come between those of a method.
type authConn struct {
	conn   *connection
	config *ClientConfig

	// extInfos counts the SSH_MSG_EXT_INFO messages of the server.
	extInfos int

	// broken is why the connection itself ended.
	broken error
}

const (
	// maxExtInfos is one message after the first key exchange and one before the end of the authentication.
	maxExtInfos = 2

	// maxExtensions is the limit of OpenSSH for one message.
	maxExtensions = 1024
)

func (a *authConn) Close() error {
	return a.conn.transport.Close()
}

func (a *authConn) writePacket(packet []byte) error {
	err := a.conn.transport.writePacket(packet)
	if err != nil {
		a.broken = err
	}
	return err
}

// readAny returns the next packet of the server.
func (a *authConn) readAny() ([]byte, error) {
	if a.config.AuthWaitCallback != nil {
		a.config.AuthWaitCallback(true)
		defer a.config.AuthWaitCallback(false)
	}
	packet, err := a.conn.transport.readPacket()
	if err != nil {
		a.broken = err
	}
	return packet, err
}

func (a *authConn) readPacket() ([]byte, error) {
	for {
		packet, err := a.readAny()
		if err != nil {
			return nil, err
		}
		switch packet[0] {
		case msgUserAuthBanner:
			if err := handleBannerResponse(a.conn.transport, packet); err != nil {
				return nil, err
			}
		case msgExtInfo:
			if err := a.addExtensions(packet); err != nil {
				return nil, err
			}
		case msgPing, msgPong, msgUnimplemented:
			// OpenSSH answers no ping before the end of the authentication either.
		default:
			return packet, nil
		}
	}
}

// addExtensions keeps what the server announces, as RFC 8308 describes.
func (a *authConn) addExtensions(packet []byte) error {
	a.extInfos++
	if a.extInfos > maxExtInfos {
		return unexpectedMessageError(msgUserAuthSuccess, msgExtInfo)
	}
	var extInfo extInfoMsg
	if err := Unmarshal(packet, &extInfo); err != nil {
		return err
	}
	if extInfo.NumExtensions >= maxExtensions {
		return parseError(msgExtInfo)
	}
	payload := extInfo.Payload
	for range extInfo.NumExtensions {
		name, rest, ok := parseString(payload)
		if !ok {
			return parseError(msgExtInfo)
		}
		value, rest, ok := parseString(rest)
		if !ok {
			return parseError(msgExtInfo)
		}
		payload = rest
		switch string(name) {
		case extHostBound, extPing, extAgentForward:
			// Only the first message can turn these on.
			if a.extInfos > 1 {
				continue
			}
		}
		a.conn.extensions[string(name)] = value
	}
	return nil
}

// The extensions that OpenSSH announces with the first value.
const (
	extHostBound    = "publickey-hostbound@openssh.com"
	extPing         = "ping@openssh.com"
	extAgentForward = "agent-forward"
	// extInfoInAuth is from a client that takes a second message from the server.
	extInfoInAuth = "ext-info-in-auth@openssh.com"
)

// clientConfig returns the config of the client that authenticates over c.
func clientConfig(c packetConn) *ClientConfig {
	if a, ok := c.(*authConn); ok {
		return a.config
	}
	return &ClientConfig{}
}

// boundHostKey returns the host key that public key signatures have to name, or nil when they name none.
func boundHostKey(c packetConn, extensions map[string][]byte) ([]byte, error) {
	a, ok := c.(*authConn)
	if !ok || a.config.PublicKeyBinding == HostBoundNever {
		return nil, nil
	}
	always := a.config.PublicKeyBinding == HostBoundAlways
	if !always && string(extensions[extHostBound]) != "0" {
		return nil, nil
	}
	if t, ok := a.conn.transport.(*handshakeTransport); ok && len(t.firstHostKey) > 0 {
		return t.firstHostKey, nil
	}
	if always {
		return nil, errors.New("ssh: the server has no key to bind a signature to")
	}
	return nil, nil
}
