// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package agent

import (
	"errors"
	"io"
	"net"
	"sync"

	"golang.org/x/crypto/ssh"
)

// RequestAgentForwarding sets up agent forwarding for the session.
// ForwardToAgent or ForwardToRemote should be called to route
// the authentication requests.
func RequestAgentForwarding(session *ssh.Session) error {
	ok, err := session.SendRequest(session.AgentForwardRequest(), true, nil)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("forwarding request denied")
	}
	return nil
}

// ForwardToAgent routes authentication requests to the given keyring.
func ForwardToAgent(client *ssh.Client, keyring Agent) error {
	return handleChannels(client, func(channel ssh.Channel) {
		ServeAgent(keyring, channel)
		channel.Close()
	})
}

const (
	channelType = "auth-agent@openssh.com"
	// channelTypeRFC is the type that RFC 9987 defines.
	channelTypeRFC = "agent-connect"
)

// handleChannels calls serve for each channel that a server opens to the agent.
func handleChannels(client *ssh.Client, serve func(ssh.Channel)) error {
	for _, name := range []string{channelType, channelTypeRFC} {
		channels := client.HandleChannelOpen(name)
		if channels == nil {
			return errors.New("agent: already have handler for " + name)
		}

		go func() {
			for ch := range channels {
				channel, reqs, err := ch.Accept()
				if err != nil {
					continue
				}
				go ssh.DiscardRequests(reqs)
				go io.Copy(io.Discard, channel.Stderr())
				go serve(channel)
			}
		}()
	}
	return nil
}

// ForwardToRemote routes authentication requests to the ssh-agent
// process serving on the given unix socket.
func ForwardToRemote(client *ssh.Client, addr string) error {
	conn, err := net.Dial("unix", addr)
	if err != nil {
		return err
	}
	conn.Close()

	return handleChannels(client, func(channel ssh.Channel) {
		forwardUnixSocket(channel, addr)
	})
}

func forwardUnixSocket(channel ssh.Channel, addr string) {
	conn, err := net.Dial("unix", addr)
	if err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		io.Copy(conn, channel)
		conn.(*net.UnixConn).CloseWrite()
		wg.Done()
	}()
	go func() {
		io.Copy(channel, conn)
		channel.CloseWrite()
		wg.Done()
	}()

	wg.Wait()
	conn.Close()
	channel.Close()
}
