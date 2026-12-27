// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/quicinitial"
	"github.com/iprodev/novracore/internal/quicinitial/initialtest"
)

// The way of a connection is remembered while its flow is open and some minutes after,
// for the same device, address and port; two different ones are told as two.
func TestWays(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	w := &Ways[string]{Now: func() time.Time { return at }}
	site, other := netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("192.0.2.1:8443")
	want := func(device string, dst netip.AddrPort, way string, n int) {
		t.Helper()
		if got, different := w.Of(device, dst); different != n || n == 1 && got != way {
			t.Errorf("%s to %v: %q, %d different; want %q, %d", device, dst, got, different, way, n)
		}
	}
	want("a", site, "", 0)
	over := w.Took("a", site, "proxy")
	want("a", site, "proxy", 1)
	want("a", other, "", 0)
	want("b", site, "", 0)
	at = at.Add(3 * time.Hour) // a long download
	w.Took("b", site, "direct")()
	want("a", site, "proxy", 1)
	again := w.Took("a", site, "proxy")
	over()
	over() // once is enough
	want("a", site, "proxy", 1)
	at = at.Add(waysFor + time.Second)
	want("a", site, "proxy", 1)
	again()
	at = at.Add(waysFor - time.Second)
	want("a", site, "proxy", 1)
	direct := w.Took("a", site, "direct")
	want("a", site, "", 2)
	at = at.Add(2 * time.Second)
	want("a", site, "direct", 1)
	direct()
	at = at.Add(waysFor + time.Second)
	want("a", site, "", 0)
	w.Took("c", other, "direct")()
	if w.kept != 1 || len(w.of) != 1 {
		t.Errorf("%d ways of %d devices are kept, want 1 of 1", w.kept, len(w.of))
	}
}

// A device that goes to many addresses makes room for its own by its own, and no number
// of devices has more kept than the bound; what is open is kept in any case.
func TestWaysHaveABound(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	w := &Ways[int]{Now: func() time.Time { return at }}
	to := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), uint16(1+i/256))
	}
	first := w.Took("busy", to(0), 0)
	w.Took("quiet", to(0), 0)()
	for i := 1; i < 3*mostWays; i++ {
		at = at.Add(time.Millisecond)
		w.Took("busy", to(i), i)()
	}
	if n := w.of["busy"].n; n != mostWays {
		t.Errorf("%d ways are kept of one device, want %d", n, mostWays)
	}
	for i, n := range map[int]int{0: 1, 1: 0, 3*mostWays - 1: 1, 2*mostWays + 1: 1, 2 * mostWays: 0} {
		if _, got := w.Of("busy", to(i)); got != n {
			t.Errorf("of the %dth: %d ways, want %d", i, got, n)
		}
	}
	if _, n := w.Of("quiet", to(0)); n != 1 {
		t.Error("one device's room was made at the cost of another's")
	}
	first()
	for d := range 100 {
		for i := range mostWays {
			w.Took(fmt.Sprint(d), to(i), 0)()
		}
	}
	if w.kept > mostWaysOfAll {
		t.Errorf("%d ways are kept of all", w.kept)
	}
	at = at.Add(2 * waysFor)
	w.Took("last", to(0), 0)
	if w.kept != 1 || len(w.of) != 1 {
		t.Errorf("%d ways of %d devices are kept after all were over", w.kept, len(w.of))
	}
}

func TestWaysTogether(t *testing.T) {
	var w Ways[int]
	var wg sync.WaitGroup
	for d := range 8 {
		wg.Go(func() {
			for i := range 2000 {
				dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 443)
				over := w.Took(fmt.Sprint(d%3), dst, i%2)
				if _, n := w.Of(fmt.Sprint(d%3), dst); n == 0 {
					t.Error("an open flow's way is not remembered")
				}
				over()
			}
		})
	}
	wg.Wait()
}

// What goes on with a QUIC connection is told from what begins one, and from torrents.
func TestGoesOnWithQUIC(t *testing.T) {
	c := &initialtest.Client{Version: quicinitial.Version1, DCID: testDCID}
	utp := []byte{0x41, 0, 0, 1, 1, 2, 3, 4, 0, 0, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0}
	for what, tc := range map[string]struct {
		d    []byte
		want bool
	}{
		"a short header":       {append([]byte{0x40, 1, 2, 3}, make([]byte, 1196)...), true},
		"a short one":          {append([]byte{0x7f}, make([]byte, 30)...), true},
		"an Initial":           {c.Initial(1200, []byte{1}), false},
		"0-RTT":                {c.ZeroRTT(1200), false},
		"nothing":              {nil, false},
		"DNS":                  {append([]byte{0x12, 0x34, 1, 0, 0, 1}, make([]byte, 20)...), false},
		"STUN":                 {[]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, false},
		"RTP":                  {append([]byte{0x80, 111}, make([]byte, 160)...), false},
		"the opening of uTP":   {utp, false},
		"a message of the DHT": {[]byte("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"), false},
	} {
		if got := GoesOnWithQUIC(tc.d); got != tc.want {
			t.Errorf("%s: %v (%q)", what, got, DatagramProtocol(tc.d))
		}
	}
}
