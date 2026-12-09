// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/session"
)

// What follows is what a server program needs besides Config and Run, in
// this package's own names: the packages behind them are the core's own
// and cannot be imported from outside it.

// Policy says where a relay server may connect on a client's behalf.
type Policy = relay.Policy

// The protocols a server speaks.
const (
	ProtocolNovra = session.ProtocolNovra // Novra's own
	ProtocolDnstt = session.ProtocolDnstt // stock dnstt's, for its clients
)

// The exits a client's profile can name: what the server does with a
// stream, as the client sees it.
const (
	ExitRelay  = "relay"  // the server connects where the client asks
	ExitSOCKS5 = "socks5" // the server pipes to a SOCKS5 proxy
)

// KeySize is the size of a private or a public key, in bytes.
const KeySize = noise.KeySize

// ErrBadKey is returned for a key of the wrong size or not in hexadecimal.
var ErrBadKey = noise.ErrBadKey

// GenerateKey makes a server's key pair.
func GenerateKey() (private, public []byte, err error) { return noise.GenerateKey() }

// PublicKey returns the public key of a private key.
func PublicKey(private []byte) ([]byte, error) { return noise.PublicKey(private) }

// ParseKey reads a key as FormatKey writes it.
func ParseKey(text string) ([]byte, error) { return noise.ParseKey(text) }

// FormatKey writes a key as text: hexadecimal.
func FormatKey(key []byte) string { return noise.FormatKey(key) }

// Link returns the novra:// link of the profile a client needs to reach a
// server: what its operator hands to its users.
func Link(o LinkOptions) (string, error) {
	p, err := ClientProfile(o)
	if err != nil {
		return "", err
	}
	return config.EncodeLink(p)
}
