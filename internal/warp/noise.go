// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// Noise is a few datagrams of random bytes sent to a WireGuard endpoint
// right before each handshake initiation, on the same path. WireGuard's
// first message has a fixed size and a fixed first byte, which is what a
// censor that recognises it by its first datagrams looks for; datagrams in
// front of it change what such a censor sees. The endpoint drops them:
// their first byte is not one of WireGuard's message types, and WireGuard
// ignores what it cannot read.
//
// The first datagram may instead look like the start of another protocol
// (First), so that a censor that classifies a flow by its first datagram
// takes it for that.
//
// Where it helps is not known from here: it is what tools used against
// censors do for WARP (AmneziaWG's junk packets and its imitated first
// packet), and it was not tried from inside Iran.
type Noise struct {
	// First, if set, is what the first datagram imitates: NoiseQUIC, the
	// first packet of a QUIC connection, NoiseDNS, a DNS question, or
	// NoiseSTUN, a STUN binding request. It comes before the Count
	// datagrams of random bytes.
	First string
	// Count is how many datagrams of random bytes go before each
	// initiation; zero sends none.
	Count int
	// MinSize and MaxSize bound the size of each, in bytes.
	MinSize, MaxSize int
	// MinDelay and MaxDelay bound the pause after each.
	MinDelay, MaxDelay time.Duration
}

// DefaultNoise is the noise of a WARP link that does not say otherwise:
// five datagrams of 16 to 64 bytes, 5 to 20 ms apart, which delays a
// handshake by about 60 ms.
var DefaultNoise = Noise{Count: 5, MinSize: 16, MaxSize: 64, MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond}

// Limits of Noise, so that a link cannot make a handshake wait long or
// send much.
const (
	MaxNoiseCount = 32
	MaxNoiseSize  = 1200
	MaxNoiseDelay = 500 * time.Millisecond
)

// What the first datagram of noise may imitate.
const (
	NoiseDNS  = "dns"
	NoiseSTUN = "stun"
)

// Validate says what is wrong with n, if anything.
func (n Noise) Validate() error {
	switch {
	case n.First != "" && n.First != NoiseQUIC && n.First != NoiseDNS && n.First != NoiseSTUN:
		return fmt.Errorf("first: want %s, %s, %s or nothing", NoiseQUIC, NoiseDNS, NoiseSTUN)
	case n.Count < 0 || n.Count > MaxNoiseCount:
		return fmt.Errorf("count: want 0 to %d", MaxNoiseCount)
	case n.Count == 0:
		return nil
	case n.MinSize < 1 || n.MaxSize > MaxNoiseSize || n.MinSize > n.MaxSize:
		return fmt.Errorf("size: want from 1 to %d bytes, the least first", MaxNoiseSize)
	case n.MinDelay < 0 || n.MaxDelay > MaxNoiseDelay || n.MinDelay > n.MaxDelay:
		return fmt.Errorf("delay: want from 0 to %v, the least first", MaxNoiseDelay)
	}
	return nil
}

// Send writes the noise with write, pausing between datagrams, until it is
// all sent, write fails, or ctx ends.
func (n Noise) Send(ctx context.Context, write func([]byte) error) error {
	if n.First != "" {
		first, err := imitation(n.First)
		if err != nil {
			return err
		}
		if err := write(first); err != nil {
			return err
		}
		if err := n.pause(ctx); err != nil {
			return err
		}
	}
	for i := 0; i < n.Count; i++ {
		size := between(n.MinSize, n.MaxSize)
		b := make([]byte, size)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		// Not a WireGuard message: its types are 1 to 4.
		b[0] = byte(5 + between(0, 250))
		if err := write(b); err != nil {
			return err
		}
		if err := n.pause(ctx); err != nil {
			return err
		}
	}
	return nil
}

// pause waits for a time between MinDelay and MaxDelay.
func (n Noise) pause(ctx context.Context) error {
	pause := time.Duration(between(int(n.MinDelay), int(n.MaxDelay)))
	if pause <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(pause)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// imitatedNames are what an imitated DNS question asks for: names that
// are asked for everywhere.
var imitatedNames = []string{"www.google.com", "www.apple.com", "www.microsoft.com", "www.cloudflare.com", "www.wikipedia.org"}

// imitation returns a datagram that looks like the start of the protocol
// named. Its first byte is never one of WireGuard's message types.
func imitation(kind string) ([]byte, error) {
	var id [12]byte
	rand.Read(id[:])
	switch kind {
	case NoiseQUIC:
		return quicInitial(imitatedNames[between(0, len(imitatedNames)-1)])
	case NoiseSTUN:
		// A binding request (RFC 8489): type 1, no attributes, the
		// magic cookie, a random transaction ID.
		b := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42}
		return append(b, id[:]...), nil
	default:
		// A recursive question for an A record, with a random ID whose
		// first byte is 5 or more.
		b := []byte{byte(5 + between(0, 250)), id[0], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
		for _, label := range strings.Split(imitatedNames[between(0, len(imitatedNames)-1)], ".") {
			b = append(b, byte(len(label)))
			b = append(b, label...)
		}
		return append(b, 0, 0, 1, 0, 1), nil
	}
}

// IsNoise reports whether a datagram is no WireGuard message: what Send
// sends.
func IsNoise(b []byte) bool { return len(b) == 0 || b[0] < 1 || b[0] > 4 }

// between returns a random number from lo to hi, both included.
func between(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	var b [8]byte
	rand.Read(b[:])
	return lo + int(binary.LittleEndian.Uint64(b[:])%uint64(hi-lo+1))
}
