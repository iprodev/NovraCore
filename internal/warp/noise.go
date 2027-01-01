// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/iprodev/novracore/internal/stunmsg"
	"github.com/iprodev/novracore/internal/udpway"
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
// Where random bytes help is not known from here: they are what tools used
// against censors send for WARP (AmneziaWG's junk packets and its imitated
// first packet), and were not tried from inside Iran. A call's beginning was,
// by others, over HTTP/3: there a flow over UDP that begins as nothing known
// is stopped after 13 to 19 packets, and one that begins so is not.
type Noise struct {
	// First, if set, is what the first datagram imitates: NoiseQUIC, the
	// first packet of a QUIC connection, or NoiseDNS, a DNS question. It
	// comes before the Count datagrams of random bytes. With NoiseSTUN the
	// flow begins as a call does, and nothing else is sent, which would be
	// no call's: that goes on each path to the endpoint, ahead of whatever is
	// first on it, and again after a silence (Over), not before each
	// handshake.
	First string
	// Count is how many datagrams of random bytes go before each
	// initiation; zero sends none.
	Count int
	// MinSize and MaxSize bound the size of each, in bytes.
	MinSize, MaxSize int
	// MinDelay and MaxDelay bound the pause after each.
	MinDelay, MaxDelay time.Duration
}

// CallNoise is the noise of a WARP link that does not say otherwise: the flow
// begins as a call does.
var CallNoise = Noise{First: NoiseSTUN}

// RandomNoise is five datagrams of 16 to 64 bytes, 5 to 20 ms apart, which delays
// a handshake by about 60 ms: what is left out of a link's noise is as in it.
var RandomNoise = Noise{Count: 5, MinSize: 16, MaxSize: 64, MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond}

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
	NoiseSTUN = udpway.FirstSTUN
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

// None reports whether n sends nothing.
func (n Noise) None() bool { return n.First == "" && n.Count == 0 }

// String says n in a few words, for the log.
func (n Noise) String() string {
	switch {
	case n.First == NoiseSTUN:
		return "a call's first packets (stun)"
	case n.First != "" && n.Count > 0:
		return "a " + n.First + " packet and random bytes"
	case n.First != "":
		return "a " + n.First + " packet"
	case n.Count > 0:
		return "random bytes"
	}
	return "none"
}

// Over returns link, a path to the endpoint, as n has it begin, and what of n
// is left to go before each handshake.
func (n Noise) Over(link net.PacketConn) (net.PacketConn, Noise) {
	if n.First != NoiseSTUN {
		return link, n
	}
	return udpway.Greeting(link, udpway.FirstSTUN), Noise{}
}

// Send writes the noise with write, pausing between datagrams, until it is
// all sent, write fails, or ctx ends.
func (n Noise) Send(ctx context.Context, write func([]byte) error) error {
	if n.First == NoiseSTUN {
		for _, b := range stunmsg.CallStart() {
			if err := write(b); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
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
		// Not a WireGuard message, in either form: its types are 1 to 4.
		b[0] = byte(5 + between(0, taggedType-5))
		if err := write(b); err != nil {
			return err
		}
		if err := n.pause(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Packets returns the datagrams of the noise, to go one right after another.
func (n Noise) Packets() [][]byte {
	n.MinDelay, n.MaxDelay = 0, 0
	var out [][]byte
	n.Send(context.Background(), func(b []byte) error { out = append(out, b); return nil })
	return out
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
	var id [1]byte
	rand.Read(id[:])
	switch kind {
	case NoiseQUIC:
		return quicInitial(imitatedNames[between(0, len(imitatedNames)-1)])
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
