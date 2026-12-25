// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"maps"
	"slices"
	"strings"
)

// compatMaxVersionBytes is the limit of OpenSSH for a line of the version exchange.
const compatMaxVersionBytes = 8192

// softwareVersion returns the part of a version string that names the software.
func softwareVersion(version []byte) string {
	_, rest, _ := strings.Cut(string(version), "-")
	_, software, _ := strings.Cut(rest, "-")
	return software
}

// compatKeyExchanges returns the key exchanges of the config that work with the server.
func (t *handshakeTransport) compatKeyExchanges() []string {
	server := softwareVersion(t.serverVersion)
	padsWrong := strings.HasPrefix(server, "OpenSSH_6.5") ||
		strings.HasPrefix(server, "OpenSSH_6.6") && !strings.HasPrefix(server, "OpenSSH_6.6.1")
	if !t.config.OpenSSHCompat || !padsWrong {
		return t.config.KeyExchanges
	}
	return slices.DeleteFunc(slices.Clone(t.config.KeyExchanges), func(algo string) bool {
		return algo == keyExchangeCurve25519LibSSH
	})
}

// compatExtensions returns the extensions as they count for a public key.
func compatExtensions(c packetConn, key PublicKey, extensions map[string][]byte) map[string][]byte {
	a, ok := c.(*authConn)
	if !ok || !a.config.OpenSSHCompat || key.Type() != KeyAlgoRSA ||
		!strings.HasPrefix(softwareVersion(a.conn.serverVersion), "OpenSSH_7.4") {
		return extensions
	}
	if _, ok := extensions["server-sig-algs"]; !ok {
		return extensions
	}
	// OpenSSH 7.4 takes SHA-2 signatures of an RSA key and does not list them.
	fixed := maps.Clone(extensions)
	fixed["server-sig-algs"] = []byte(KeyAlgoRSASHA256 + "," + KeyAlgoRSASHA512)
	return fixed
}

// kexStrength returns how many bytes of strength a key exchange has to give to these algorithms.
func (a *DirectionAlgorithms) kexStrength() int {
	mode := cipherModes[a.Cipher]
	need := max(mode.keySize, mode.ivSize)
	if a.Cipher == InsecureCipherTripleDESCBC {
		// Triple DES is worth less than the size of its key.
		need = 14
	}
	if mac := macModes[a.MAC]; mac != nil {
		need = max(need, mac.keySize)
	}
	return need
}

// compatGroupBits returns the size of the group to ask a server for, see RFC 4419. The sizes are those of OpenSSH.
func (t *handshakeTransport) compatGroupBits(algs *NegotiatedAlgorithms) uint32 {
	if !t.config.OpenSSHCompat {
		return dhGroupExchangePreferredBits
	}
	var size uint32
	switch strength := 8 * max(algs.Read.kexStrength(), algs.Write.kexStrength()); {
	case strength <= 112:
		size = 2048
	case strength <= 128:
		size = 3072
	case strength <= 192:
		size = 7680
	default:
		size = 8192
	}
	if strings.HasPrefix(softwareVersion(t.serverVersion), "Cisco-1.") {
		// This server refuses a larger group.
		size = min(size, 4096)
	}
	return size
}
