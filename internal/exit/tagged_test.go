// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
)

func addressOf(t *testing.T, s string) transport.Address {
	t.Helper()
	a, err := transport.ParseAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// A tunnel in WireGuard's newer form comes up each time, though the library numbers
// its sessions with more bits than that form has; carries both ways; keeps its tag
// when its keys are made anew; and is not held up by an endpoint that asks for a
// cookie. Nothing of it looks as WireGuard's own form does.
func TestWireGuardTagged(t *testing.T) {
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	wire := testpeer.Between(t, peer.Endpoint, nil)
	options := withOption(withOption(wireGuardOptionsFor(peer, private, [3]byte{9, 9, 9}), "endpoint", wire.Addr), "form", warp.FormTagged)
	up := func(ctx context.Context) *wireGuard {
		t.Helper()
		st, err := WarpWGSpec.New(ctx, transport.Env{}, carrier.Direct{}, options)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.(transport.Warmer).Warm(ctx); err != nil {
			st.Close()
			t.Fatalf("%v; the peer saw %+v", err, peer.Tagged())
		}
		return st.(*wireGuard)
	}
	echo := func(ctx context.Context, w *wireGuard, size int) error {
		pc, err := w.DialPacket(ctx, addressOf(t, "10.9.0.1:7"))
		if err != nil {
			return err
		}
		defer pc.Close()
		pc.SetDeadline(time.Now().Add(time.Second))
		msg := strings.Repeat("x", size)
		pc.WriteTo([]byte(msg), nil)
		buf := make([]byte, 2048)
		n, _, err := pc.ReadFrom(buf)
		if err == nil && string(buf[:n]) != strings.ToUpper(msg) {
			err = fmt.Errorf("%d bytes came back of %d", n, size)
		}
		return err
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	const tunnels = 60
	for i := range tunnels {
		began := time.Now()
		w := up(ctx)
		if took := time.Since(began); took > time.Second {
			t.Errorf("tunnel %d took %v", i, took)
		}
		if err := echo(ctx, w, 1+i*20); err != nil {
			t.Errorf("tunnel %d: %v", i, err)
		}
		w.Close()
		time.Sleep(2 * warp.ProbeInterval) // handshakes of one device, one after another
	}
	if s := peer.Tagged(); s.Handshakes != tunnels || s.First != tunnels || s.WrongMAC+s.WrongTag > 0 {
		t.Errorf("the peer saw %+v of %d tunnels", s, tunnels)
	}

	// The same tunnel with new keys, again and again.
	w := up(ctx)
	defer func() { w.Close() }()
	before := peer.Tagged()
	const renewals = 5
	for i := range renewals {
		time.Sleep(2 * warp.ProbeInterval)
		w.dev.LookupPeer(device.NoisePublicKey(peer.Public)).ExpireCurrentKeypairs()
		if err := echo(ctx, w, 100); err != nil {
			t.Errorf("with its keys made anew %d times: %v", i+1, err)
		}
	}
	if s := peer.Tagged(); s.Handshakes != before.Handshakes+renewals || s.First != before.First {
		t.Errorf("the peer saw %+v, and before the keys were made anew %+v", s, before)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		return w.DialStream(ctx, addressOf(t, address))
	}}}
	resp, err := client.Get("http://10.9.0.1:80/")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != testpeer.Body {
		t.Errorf("%d bytes, %v", len(body), err)
	}

	// An endpoint that asks for a cookie: another tunnel, and the same one.
	peer.AskCookies(true)
	for i := range 20 {
		time.Sleep(2 * warp.ProbeInterval)
		began := time.Now()
		o := up(ctx)
		if took := time.Since(began); took > time.Second {
			t.Errorf("asked for a cookie, tunnel %d took %v", i, took)
		}
		if err := echo(ctx, o, 100); err != nil {
			t.Errorf("asked for a cookie, tunnel %d: %v", i, err)
		}
		o.Close()
	}
	if s := peer.Tagged(); s.Cookies != 20 {
		t.Errorf("asked for a cookie %d times", s.Cookies)
	}

	for _, p := range wire.Packets() {
		if b := p.B[0]; b >= 1 && b <= 4 {
			t.Fatalf("a packet of %d bytes begins with %#02x", len(p.B), b)
		}
	}
}

// An endpoint that knows the tag no more, as one started anew, is greeted without
// one after the first handshake that got no answer.
func TestATagThatIsForgotten(t *testing.T) {
	_, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	tagged := warp.NewTagged(public, peer.Public)
	greeting := func() []byte {
		msg := make([]byte, 148)
		msg[0], msg[7] = 1, 0x99 // a number of all 32 bits
		return tagged.Send(msg)
	}
	first := greeting()
	if [4]byte(first[1:5]) != [4]byte{} {
		t.Fatalf("the first handshake bears the tag %x", first[1:5])
	}

	// Its answer: a message of the peer's, as it would be.
	answer := make([]byte, 92)
	answer[0] = 2
	copy(answer[4:], []byte{5, 6, 7, 0})
	copy(answer[8:], []byte{first[7], first[5], first[6], 0})
	var mark device.CookieGenerator
	mark.Init(device.NoisePublicKey(public))
	mark.AddMacs(answer)
	tag := warp.Tag{1, 2, 3, 4}
	tag.Put(answer)
	msg, again := tagged.Receive(append(bytes.Clone(answer), make([]byte, 700)...))
	if len(msg) != 92 || again != nil || msg[11] != 0x99 {
		t.Fatalf("the answer is given as %x", msg)
	}
	if next := greeting(); warp.Tag(next[1:5]) != tag {
		t.Errorf("the next handshake bears %x", next[1:5])
	}
	if next := greeting(); warp.Tag(next[1:5]) != (warp.Tag{}) {
		t.Errorf("the one after a handshake that got no answer bears %x", next[1:5])
	}
	data := make([]byte, 64)
	data[0] = 4
	if data = tagged.Send(data); warp.Tag(data[1:5]) != tag {
		t.Errorf("data bears %x meanwhile", data[1:5])
	}
}
