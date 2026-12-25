// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"io"
	"slices"
)

// HostbasedKey is a key of the client's machine that vouches for the user, see RFC 4252, section 9.
type HostbasedKey struct {
	// Algorithm is the public key algorithm, and may be a certificate type.
	Algorithm string
	PublicKey PublicKey
	// ClientHost is the full name of the client's machine. OpenSSH ends it with a dot.
	ClientHost string
	// ClientUser is the name of the user on the client's machine.
	ClientUser string
	Sign       func(data []byte) (*Signature, error)
}

type hostbasedCallback func() ([]HostbasedKey, error)

// HostbasedCallback returns an AuthMethod that tries the keys of the client's machine, one after the other.
func HostbasedCallback(getKeys func() (keys []HostbasedKey, err error)) AuthMethod {
	return hostbasedCallback(getKeys)
}

func (cb hostbasedCallback) method() string {
	return "hostbased"
}

func (cb hostbasedCallback) auth(session []byte, user string, c packetConn, rand io.Reader, _ map[string][]byte) (authResult, []string, error) {
	keys, err := cb()
	if err != nil {
		return authFailure, nil, err
	}
	var methods []string
	for _, key := range keys {
		payload := appendString(nil, key.Algorithm)
		payload = appendString(payload, string(key.PublicKey.Marshal()))
		payload = appendString(payload, key.ClientHost)
		payload = appendString(payload, key.ClientUser)
		request := Marshal(&userAuthRequestMsg{
			User:    user,
			Service: serviceSSH,
			Method:  cb.method(),
			Payload: payload,
		})

		// The signature covers the session and the request before it.
		sig, err := key.Sign(append(appendString(nil, string(session)), request...))
		if err != nil {
			return authFailure, methods, err
		}
		if err := c.writePacket(appendString(request, string(Marshal(sig)))); err != nil {
			return authFailure, methods, err
		}
		result, left, err := handleAuthResponse(c)
		if err != nil {
			return authFailure, methods, err
		}
		methods = left
		if result != authFailure || !slices.Contains(methods, cb.method()) {
			return result, methods, nil
		}
	}
	return authFailure, methods, nil
}
