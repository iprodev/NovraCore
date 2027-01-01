// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/stunmsg"
	"github.com/iprodev/novracore/internal/testpeer"
)

// Handshakes in the newer form, one after another, are each answered by a peer
// that has it from outside alone, also where it asks for a cookie first; and none
// of what goes, or comes, looks as WireGuard's own does.
func TestTaggedHandshakes(t *testing.T) {
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	wire := testpeer.Between(t, peer.Endpoint, nil)
	p := &Prober{PrivateKey: private, PeerPublicKey: peer.Public, Form: FormTagged, Pace: new(Pace)}
	probe := func(times int) {
		t.Helper()
		for i := range times {
			time.Sleep(ProbeInterval) // besides the pace: a machine with much to do is late at either end
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			_, err := p.Probe(ctx, netip.MustParseAddrPort(wire.Addr))
			cancel()
			if err != nil {
				t.Fatalf("handshake %d: %v; the peer saw %+v", i+1, err, peer.Tagged())
			}
		}
	}
	times := 200 // NOVRA_HANDSHAKES: how many instead
	if n, err := strconv.Atoi(os.Getenv("NOVRA_HANDSHAKES")); err == nil {
		times = n
	}
	probe(times)
	if s := peer.Tagged(); s.Handshakes != times || s.First != times || s.WrongMAC+s.WrongTag+s.Unknown > 0 {
		t.Errorf("the peer saw %+v of %d", s, times)
	}
	peer.AskCookies(true)
	probe(100)
	if s := peer.Tagged(); s.Handshakes != times+100 || s.Cookies != 100 || s.WrongMAC+s.WrongTag+s.Unknown > 0 {
		t.Errorf("the peer saw %+v, with 100 that it asked for a cookie", s)
	}

	sizes := map[int]int{}
	for _, q := range wire.Packets() {
		if b := q.B[0]; b >= 1 && b <= 4 {
			t.Fatalf("a message begins with %#02x", b)
		}
		if q.Up {
			if len(q.B) < 148+22 || len(q.B) > 148+142 {
				t.Fatalf("a handshake of %d bytes", len(q.B))
			}
			sizes[len(q.B)]++
		} else if len(q.B) > 2000 {
			t.Fatalf("an answer of %d bytes", len(q.B))
		}
	}
	if len(sizes) < 60 {
		t.Errorf("handshakes are of %d sizes alone: %v", len(sizes), sizes)
	}
}

// A handshake in the newer form that is asked for a cookie each time, or that the
// endpoint does not know, is not taken for answered.
func TestTaggedNotAnswered(t *testing.T) {
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	probe := func(form string) error {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		_, err := (&Prober{PrivateKey: private, PeerPublicKey: peer.Public, Form: form, Noise: CallNoise}).Probe(ctx, netip.MustParseAddrPort(peer.Endpoint))
		return err
	}
	peer.OnlyPlain(true)
	if err := probe(FormTagged); !errors.Is(err, ErrNoHandshake) {
		t.Errorf("an endpoint that does not know it: %v", err)
	}
	if err := probe(FormPlain); err != nil {
		t.Errorf("the same, in WireGuard's own: %v", err)
	}
	// A key it does not know: silence too.
	peer.OnlyPlain(false)
	peer.Admit(t, nil)
	if err := probe(FormTagged); !errors.Is(err, ErrNoHandshake) {
		t.Errorf("a device it does not know: %v", err)
	}
}

// What is written in the newer form is read as it was, and by the layout that the
// documentation says; what is none is not.
func TestTag(t *testing.T) {
	msg := make([]byte, wgInitiationSize)
	msg[0] = wgInitiation
	copy(msg[4:], []byte{0x11, 0x22, 0x33, 0})
	tag := Tag{0xa1, 0xb2, 0xc3, 0xd4}
	out := tag.dress(msg)
	if want := [8]byte{0xc1, 0xa1, 0xb2, 0xc3, 0xd4, 0x22, 0x33, 0x11}; [8]byte(out) != want {
		t.Errorf("it begins with %x, want %x", out[:8], want)
	}
	if [16]byte(out[wgInitiationSize-16:]) == [16]byte{} {
		t.Error("with no cookie its MAC2 is empty")
	}
	got, was := TakeTag(out)
	if was != tag || len(got) != wgInitiationSize || [8]byte(got) != [8]byte(msg) {
		t.Errorf("read as %x with the tag %x", got[:8], was)
	}
	for _, b := range [][]byte{nil, {0xc1}, {0xcf, 0, 0, 0, 0, 0, 0, 0}, append([]byte{0xcf}, make([]byte, 200)...), append([]byte{0xc0}, make([]byte, 200)...),
		append([]byte{0xc1}, make([]byte, 146)...), append([]byte{0xc2}, make([]byte, 90)...), append([]byte{0xc4}, make([]byte, 30)...), append([]byte{4}, make([]byte, 200)...), stunmsg.CallStart()[0]} {
		if got, _ := TakeTag(b); got != nil {
			t.Errorf("%x is taken for a message", b[:min(len(b), 8)])
		}
	}
}
