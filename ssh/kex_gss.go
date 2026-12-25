// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto"
	stdecdh "crypto/ecdh"
	"crypto/fips140"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"sync"
)

// The message numbers of a GSSAPI key exchange, see RFC 4462, section 2.1.
const (
	msgKexGSSContinue     = 31
	msgKexGSSComplete     = 32
	msgKexGSSHostKey      = 33
	msgKexGSSError        = 34
	msgKexGSSGroupRequest = 40
	msgKexGSSGroup        = 41
)

// hostKeyNull is the host key algorithm of a host that only GSSAPI proves.
const hostKeyNull = "null"

// GSSAPIKeyExchangeClient is a GSSAPIClient that can also carry a key
// exchange.
type GSSAPIKeyExchangeClient interface {
	GSSAPIClient
	// VerifyMIC checks the host's MIC of a message.
	VerifyMIC(message, mic []byte) error
	// ContextFlags reports what a finished context has.
	ContextFlags() (mutual, integrity bool)
}

// GSSAPIKeyExchange turns on the key exchanges of RFC 4462 and RFC 8732.
type GSSAPIKeyExchange struct {
	Client GSSAPIKeyExchangeClient
	// Target is the name of the host, without a service.
	Target string
	// Delegate lends the user's credentials to the host.
	Delegate bool
	// Algorithms are names of GSSAPIKeyExchanges, the preferred one first. The default is all.
	Algorithms []string
}

// gssShare is one side's half of the key agreement.
type gssShare struct {
	public []byte
	// agree makes the shared secret from the peer's half, as the exchange hash takes it.
	agree func(theirs []byte) (K []byte, err error)
}

// newGSSShare makes a new half in the group.
func (group *dhGroup) newGSSShare(rand io.Reader) (*gssShare, error) {
	x, err := dhPrivateExponent(rand, group.p)
	if err != nil {
		return nil, err
	}
	X := new(big.Int).Exp(group.g, x, group.p)
	public := make([]byte, intLength(X))
	marshalInt(public, X)
	return &gssShare{public[4:], func(theirs []byte) ([]byte, error) {
		// A number has the same form as a string.
		Y, _, ok := parseInt(appendString(nil, string(theirs)))
		if !ok {
			return nil, parseError(msgKexGSSComplete)
		}
		ki, err := group.diffieHellman(Y, x)
		if err != nil {
			return nil, err
		}
		if ki.Cmp(bigOne) <= 0 || ki.Cmp(group.pMinus1) >= 0 {
			return nil, errors.New("ssh: derived k is not safe")
		}
		K := make([]byte, intLength(ki))
		marshalInt(K, ki)
		return K, nil
	}}, nil
}

// groupShare makes halves in the group of another key exchange.
func groupShare(kex string) func(rand io.Reader) (*gssShare, error) {
	return func(rand io.Reader) (*gssShare, error) {
		group, ok := kexAlgoMap[kex].(*dhGroup)
		if !ok {
			return nil, fmt.Errorf("ssh: unexpected key exchange algorithm %v", kex)
		}
		return group.newGSSShare(rand)
	}
}

// curveShare makes halves on a curve.
func curveShare(curve stdecdh.Curve) func(rand io.Reader) (*gssShare, error) {
	return func(rand io.Reader) (*gssShare, error) {
		key, err := curve.GenerateKey(rand)
		if err != nil {
			return nil, err
		}
		return &gssShare{key.PublicKey().Bytes(), func(theirs []byte) ([]byte, error) {
			secret, err := curveSecret(key, theirs)
			if err != nil {
				return nil, err
			}
			ki := new(big.Int).SetBytes(secret)
			K := make([]byte, intLength(ki))
			marshalInt(K, ki)
			return K, nil
		}}, nil
	}
}

// gssMethod is one key exchange over GSSAPI. The server picks the group when newShare is nil.
type gssMethod struct {
	name     string
	hash     crypto.Hash
	newShare func(rand io.Reader) (*gssShare, error)
}

var gssMethods = []gssMethod{
	{"gss-group14-sha256-", crypto.SHA256, groupShare(KeyExchangeDH14SHA256)},
	{"gss-group16-sha512-", crypto.SHA512, groupShare(KeyExchangeDH16SHA512)},
	{"gss-nistp256-sha256-", crypto.SHA256, curveShare(stdecdh.P256())},
	{"gss-curve25519-sha256-", crypto.SHA256, curveShare(stdecdh.X25519())},
	{"gss-group14-sha1-", crypto.SHA1, groupShare(InsecureKeyExchangeDH14SHA1)},
	{"gss-gex-sha1-", crypto.SHA1, nil},
}

// GSSAPIKeyExchanges lists the names that GSSAPIKeyExchange.Algorithms can have.
func GSSAPIKeyExchanges() []string {
	var names []string
	for _, method := range gssMethods {
		names = append(names, method.name)
	}
	return names
}

// gssSuffix ends the name of each method on the wire. It names the mechanism.
func gssSuffix() string {
	sum := md5.Sum(krb5OID)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func isGSSKeyExchange(name string) bool { return strings.HasPrefix(name, "gss-") }

// gssState is the GSSAPI side of one connection.
type gssState struct {
	config *GSSAPIKeyExchange
	mu     sync.Mutex
	// ready says that a key exchange left a context, which can sign the user in.
	ready    bool
	signedIn bool
}

// names are the methods to offer.
func (g *gssState) names() []string {
	if g == nil || fips140.Enabled() {
		// The name of each method has an MD5 hash in it.
		return nil
	}
	wanted := g.config.Algorithms
	if len(wanted) == 0 {
		wanted = GSSAPIKeyExchanges()
	}
	var names []string
	for _, name := range wanted {
		if slices.ContainsFunc(gssMethods, func(m gssMethod) bool { return m.name == name }) {
			names = append(names, name+gssSuffix())
		}
	}
	return names
}

// method finds the method of a name that names has. The server is asked for a
// group of groupBits where it picks one.
func (g *gssState) method(name string, groupBits uint32) (kexAlgorithm, bool) {
	if g == nil {
		return nil, false
	}
	for _, method := range gssMethods {
		if name == method.name+gssSuffix() {
			return &gssKex{method, g, groupBits}, true
		}
	}
	return nil, false
}

// mic signs a message with the context of the key exchange.
func (g *gssState) mic(message []byte) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.ready {
		return nil, errors.New("ssh: there is no GSSAPI key exchange to sign in with")
	}
	return g.config.Client.GetMIC(message)
}

// endSignIn drops the context, which only the sign-in needs.
func (g *gssState) endSignIn() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.signedIn = true
	g.release()
}

func (g *gssState) release() {
	if g.ready {
		g.ready = false
		_ = g.config.Client.DeleteSecContext()
	}
}

type kexGSSInitMsg struct {
	Token []byte `sshtype:"30"`
	Share []byte
}

type kexGSSContinueMsg struct {
	Token []byte `sshtype:"31"`
}

type kexGSSCompleteMsg struct {
	Share    []byte `sshtype:"32"`
	MIC      []byte
	HasToken bool
	// Rest holds the last token when there is one.
	Rest []byte `ssh:"rest"`
}

type kexGSSHostKeyMsg struct {
	HostKey []byte `sshtype:"33"`
}

type kexGSSErrorMsg struct {
	Major    uint32 `sshtype:"34"`
	Minor    uint32
	Message  string
	Language string
}

// gssKex runs one method for a connection.
type gssKex struct {
	gssMethod
	state     *gssState
	groupBits uint32
}

func (k *gssKex) Server(packetConn, io.Reader, *handshakeMagics, AlgorithmSigner, string) (*kexResult, error) {
	return nil, errors.New("ssh: a server has no GSSAPI key exchange")
}

func (k *gssKex) Client(c packetConn, rand io.Reader, magics *handshakeMagics) (*kexResult, error) {
	k.state.mu.Lock()
	defer k.state.mu.Unlock()
	k.state.release()

	var mine *gssShare
	// group is the part of the exchange hash that only a group exchange has.
	var group []byte
	var err error
	if k.newShare != nil {
		mine, err = k.newShare(rand)
	} else {
		mine, group, err = k.exchangeGroup(c, rand)
	}
	if err != nil {
		return nil, err
	}
	// The context exists from the first call on, so an error has to drop it too.
	k.state.ready = true
	result, err := k.run(c, magics, mine, group)
	if err != nil || k.state.signedIn {
		k.state.release()
	}
	return result, err
}

func (k *gssKex) exchangeGroup(c packetConn, rand io.Reader) (*gssShare, []byte, error) {
	gex := &dhGEXSHA{hashFunc: k.hash, preferredBits: k.groupBits}
	request, msg, err := gex.requestGroup(c, msgKexGSSGroupRequest, msgKexGSSGroup)
	if err != nil {
		return nil, nil, err
	}
	group := &dhGroup{g: msg.G, p: msg.P, pMinus1: new(big.Int).Sub(msg.P, bigOne)}
	mine, err := group.newGSSShare(rand)
	// The hash takes both messages without their types.
	return mine, append(Marshal(request)[1:], Marshal(msg)[1:]...), err
}

func (k *gssKex) run(c packetConn, magics *handshakeMagics, mine *gssShare, group []byte) (*kexResult, error) {
	hostKey, done, err := k.talk(c, mine.public)
	if err != nil {
		return nil, err
	}
	client := k.state.config.Client
	if mutual, integrity := client.ContextFlags(); !mutual || !integrity {
		return nil, errors.New("ssh: the GSSAPI context lacks mutual authentication or integrity")
	}
	K, err := mine.agree(done.Share)
	if err != nil {
		return nil, err
	}
	h := k.hash.New()
	magics.write(h)
	writeString(h, hostKey)
	h.Write(group)
	writeString(h, mine.public)
	writeString(h, done.Share)
	h.Write(K)
	H := h.Sum(nil)
	if err := client.VerifyMIC(H, done.MIC); err != nil {
		return nil, fmt.Errorf("ssh: the host's GSSAPI proof is wrong: %w", err)
	}
	return &kexResult{H: H, K: K, HostKey: hostKey, Hash: k.hash, proven: true}, nil
}

// talk trades tokens with the host until both contexts are done.
func (k *gssKex) talk(conn packetConn, public []byte) (hostKey []byte, done *kexGSSCompleteMsg, err error) {
	config := k.state.config
	next := func(token []byte) ([]byte, bool, error) {
		return config.Client.InitSecContext("host@"+config.Target, token, config.Delegate)
	}
	token, more, err := next(nil)
	if err != nil {
		return nil, nil, err
	}
	if len(token) == 0 {
		return nil, nil, errors.New("ssh: GSSAPI made no first token")
	}
	if err := conn.writePacket(Marshal(&kexGSSInitMsg{token, public})); err != nil {
		return nil, nil, err
	}
	for first := true; ; first = false {
		packet, err := conn.readPacket()
		if err != nil {
			return nil, nil, err
		}
		switch packet[0] {
		case msgKexGSSHostKey:
			var msg kexGSSHostKeyMsg
			if err := Unmarshal(packet, &msg); err != nil {
				return nil, nil, err
			}
			if !first {
				return nil, nil, errors.New("ssh: the GSSAPI host key came late")
			}
			hostKey = msg.HostKey
		case msgKexGSSContinue:
			var msg kexGSSContinueMsg
			if err := Unmarshal(packet, &msg); err != nil {
				return nil, nil, err
			}
			if !more {
				return nil, nil, errors.New("ssh: a GSSAPI token came after the last one")
			}
			if token, more, err = next(msg.Token); err != nil {
				return nil, nil, err
			}
			if len(token) > 0 {
				if err := conn.writePacket(Marshal(&kexGSSContinueMsg{token})); err != nil {
					return nil, nil, err
				}
			}
		case msgKexGSSComplete:
			done = new(kexGSSCompleteMsg)
			if err := Unmarshal(packet, done); err != nil {
				return nil, nil, err
			}
			if done.HasToken {
				last, rest, ok := parseString(done.Rest)
				if !ok || len(rest) > 0 {
					return nil, nil, parseError(msgKexGSSComplete)
				}
				if !more {
					return nil, nil, errors.New("ssh: a GSSAPI token came after the last one")
				}
				if _, more, err = next(last); err != nil {
					return nil, nil, err
				}
			}
			if more {
				return nil, nil, errors.New("ssh: the host ended the GSSAPI exchange early")
			}
			return hostKey, done, nil
		case msgKexGSSError:
			var msg kexGSSErrorMsg
			if err := Unmarshal(packet, &msg); err != nil {
				return nil, nil, err
			}
			return nil, nil, fmt.Errorf("ssh: GSSAPI error %d.%d of the host: %q", msg.Major, msg.Minor, msg.Message)
		default:
			return nil, nil, unexpectedMessageError(msgKexGSSComplete, packet[0])
		}
	}
}

type gssapiKeyexAuth struct{}

// GSSAPIKeyexAuthMethod is an AuthMethod that signs with the context of a
// GSSAPI key exchange.
func GSSAPIKeyexAuthMethod() AuthMethod {
	return gssapiKeyexAuth{}
}

func (g gssapiKeyexAuth) method() string {
	return "gssapi-keyex"
}

func (g gssapiKeyexAuth) auth(session []byte, user string, c packetConn, _ io.Reader, _ map[string][]byte) (authResult, []string, error) {
	var state *gssState
	if a, ok := c.(*authConn); ok {
		if t, ok := a.conn.transport.(*handshakeTransport); ok {
			state = t.gss
		}
	}
	if state == nil {
		return authFailure, nil, errors.New("ssh: gssapi-keyex needs a GSSAPI key exchange")
	}
	mic, err := state.mic(buildMIC(string(session), user, serviceSSH, g.method()))
	if err != nil {
		return authFailure, nil, err
	}
	if err := c.writePacket(Marshal(&userAuthRequestMsg{
		User:    user,
		Service: serviceSSH,
		Method:  g.method(),
		Payload: appendString(nil, string(mic)),
	})); err != nil {
		return authFailure, nil, err
	}
	return handleAuthResponse(c)
}
