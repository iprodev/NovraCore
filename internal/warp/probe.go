// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/flynn/noise"

	"github.com/iprodev/novracore/internal/sockmark"
)

// WireGuard's handshake, as its paper lays it out: Noise IKpsk2 with an
// all-zero preshared key, under the prologue below, in messages of fixed
// layout that end in two MACs.
const (
	wgPrologue    = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC    = "mac1----"
	wgLabelCookie = "cookie--"
	wgCookieSize  = 64
	wgCookieNonce = 24

	wgInitiation     = 1
	wgResponse       = 2
	wgCookieReply    = 3
	wgInitiationSize = 148
	wgResponseSize   = 92
	// The Noise parts of the two messages: an ephemeral key, the
	// encrypted static key and the encrypted timestamp going out; an
	// ephemeral key and an encrypted nothing coming back.
	wgInitiationNoise = 32 + 48 + 28
	wgResponseNoise   = 32 + 16
	wgMACSize         = 16
	// tai64Base is the TAI64 label of the Unix epoch.
	tai64Base = 0x400000000000000a
	// stampGrain is what timestamps are rounded down to, as WireGuard
	// does (2^24 ns, about 17 ms). A responder only accepts a handshake
	// newer than the last from the same device, so a probe must never
	// carry a later time than a tunnel started the same instant would.
	stampGrain = 1 << 24
)

var wgCipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

// ErrNoHandshake is returned by Probe when the endpoint did not answer the
// handshake in time.
var ErrNoHandshake = errors.New("warp: no handshake")

// ErrUnderLoad is returned by Probe when the endpoint answered the
// handshake with a cookie reply: it is under load, or limits handshakes
// from here, and asks for the handshake again with the cookie, which a
// tunnel does. The reply is to this handshake (it is sealed with its MAC),
// so the endpoint is reached; whether it takes the device is not shown.
var ErrUnderLoad = errors.New("warp: the endpoint is under load and asks for the handshake again with a cookie")

// Prober tells whether WireGuard endpoints answer a device: it starts a
// handshake and checks the response, which only an endpoint that holds the
// peer's key and accepts the device can produce. No tunnel is set up.
type Prober struct {
	PrivateKey    []byte
	PeerPublicKey []byte
	// Form is how the handshake goes (FormPlain, FormTagged).
	Form string
	// Reserved goes in the reserved field of the handshake, as in every
	// message of a WARP tunnel in the plain form.
	Reserved [3]byte
	// Noise goes before the handshake, as the tunnel sends it.
	Noise Noise
	// Resend, if set, is how long the handshake waits for an answer
	// before it is sent again, once: a datagram can be lost. A
	// responder takes one handshake of a time only once, so one that
	// arrived twice is answered once.
	Resend time.Duration
	// Pace, if set, is what probes of one device that go on at once share.
	Pace *Pace
}

// Pace has the handshakes of probes of one device go one after another,
// ProbeInterval apart, whatever goes ahead of each: a responder takes none that is
// older than the last it took, nor one that follows it at once, and many endpoints
// may be one.
type Pace struct {
	mu   sync.Mutex
	last time.Time
}

// send sends the next handshake, once its time has come.
func (p *Pace) send(ctx context.Context, send func() error) error {
	if p == nil {
		return send()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-time.After(time.Until(p.last.Add(ProbeInterval))):
	case <-ctx.Done():
		return ctx.Err()
	}
	p.last = time.Now()
	return send()
}

// again notes that a handshake goes now that went before, and is taken only now: the next
// comes no sooner after it than after any.
func (p *Pace) again() {
	if p != nil {
		p.mu.Lock()
		p.last = time.Now()
		p.mu.Unlock()
	}
}

// Probe starts a handshake with the endpoint and returns how long the
// response took.
func (p *Prober) Probe(ctx context.Context, endpoint netip.AddrPort) (time.Duration, error) {
	private, err := ecdh.X25519().NewPrivateKey(p.PrivateKey)
	if err != nil || len(p.PeerPublicKey) != keySize {
		return 0, errors.New("warp: probing needs the device's key and the peer's")
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:           wgCipherSuite,
		Pattern:               noise.HandshakeIK,
		Initiator:             true,
		Prologue:              []byte(wgPrologue),
		PresharedKey:          make([]byte, 32),
		PresharedKeyPlacement: 2,
		StaticKeypair:         noise.DHKey{Private: p.PrivateKey, Public: private.PublicKey().Bytes()},
		PeerStatic:            p.PeerPublicKey,
	})
	if err != nil {
		return 0, err
	}

	conn, err := sockmark.DialUDP(ctx, endpoint)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	defer stop()
	if err := p.Noise.Send(ctx, func(b []byte) error { _, err := conn.Write(b); return err }); err != nil {
		if ctx.Err() != nil {
			return 0, ErrNoHandshake
		}
		return 0, err
	}
	keys, tagged := wgKeysOf(p.PeerPublicKey), p.Form == FormTagged
	var msg []byte
	var start time.Time
	send := func() error {
		start = time.Now()
		out := msg
		if tagged {
			out = Tag{}.dress(msg)
		}
		_, err := conn.Write(out)
		return err
	}
	if err := p.Pace.send(ctx, func() error {
		// The time in it is that at which it goes.
		if msg, err = p.initiation(hs, &keys); err != nil {
			return err
		}
		return send()
	}); err != nil {
		if ctx.Err() != nil {
			return 0, ErrNoHandshake
		}
		return 0, err
	}
	resent := p.Resend <= 0
	if !resent {
		conn.SetReadDeadline(start.Add(p.Resend))
	}
	baked := false            // it went again with a cookie
	buf := make([]byte, 2048) // room for what follows an answer in the tagged form
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ErrNoHandshake
			}
			var timeout interface{ Timeout() bool }
			if !resent && errors.As(err, &timeout) && timeout.Timeout() {
				resent = true
				if err := send(); err != nil {
					return 0, err
				}
				// Until ctx ends, which ends the read; it may have
				// ended while the deadline was being put off.
				conn.SetReadDeadline(time.Time{})
				if ctx.Err() != nil {
					return 0, ErrNoHandshake
				}
				continue
			}
			return 0, err
		}
		rtt := time.Since(start)
		got := buf[:n]
		if tagged {
			got, _ = TakeTag(got)
		}
		if len(got) == wgCookieSize && got[0] == wgCookieReply && [4]byte(got[4:]) == [4]byte(msg[4:]) {
			cookie, ok := keys.open(got, msg)
			switch {
			case !ok:
				continue // not sealed for this handshake
			case !tagged || baked:
				return rtt, ErrUnderLoad
			}
			// As the tunnel does (Tagged).
			withCookie(msg, cookie)
			baked = true
			p.Pace.again()
			if err := send(); err != nil {
				return 0, err
			}
			continue
		}
		if len(got) != wgResponseSize || got[0] != wgResponse || [4]byte(got[8:]) != [4]byte(msg[4:]) {
			continue // not an answer to this handshake
		}
		if _, _, _, err := hs.ReadMessage(nil, got[12:12+wgResponseNoise]); err != nil {
			return 0, errors.New("warp: the endpoint answered with a response that does not verify")
		}
		return rtt, nil
	}
}

// initiation is the first message of the handshake hs, as WireGuard has it: type,
// reserved, our number, the Noise message with the time as payload, MAC1, and an
// empty MAC2.
func (p *Prober) initiation(hs *noise.HandshakeState, to *wgKeys) ([]byte, error) {
	msg := make([]byte, 8, wgInitiationSize)
	msg[0] = wgInitiation
	if _, err := rand.Read(msg[4:]); err != nil {
		return nil, err
	}
	if p.Form == FormTagged {
		msg[7] = 0 // a number has three bytes there
	}
	now := time.Now()
	var stamp [12]byte
	binary.BigEndian.PutUint64(stamp[:], tai64Base+uint64(now.Unix()))
	binary.BigEndian.PutUint32(stamp[8:], uint32(now.Nanosecond())&^(stampGrain-1))
	msg, _, _, err := hs.WriteMessage(msg, stamp[:])
	if err != nil || len(msg) != 8+wgInitiationNoise {
		return nil, fmt.Errorf("warp: building the handshake: %v", err)
	}
	msg = append(msg, make([]byte, 2*wgMACSize)...)
	to.mark(msg)
	if p.Form == FormPlain {
		// These go on last: the MAC is over the message as WireGuard itself
		// knows it.
		copy(msg[1:4], p.Reserved[:])
	}
	return msg, nil
}
