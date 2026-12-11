// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// TestFoundRate drives the rate a resolver is found to take, window by
// window, against a resolver that drops what it is sent past capacity
// queries a second, and a little more at random besides.
func TestFoundRate(t *testing.T) {
	for _, tc := range []struct {
		name               string
		capacity, offered  float64
		background         float64 // share lost whatever the rate
		wantLow, wantHigh  float64
		wantFromStartAbove bool
	}{
		{name: "a resolver that limits", capacity: 40, offered: 300, wantLow: 20, wantHigh: 80},
		{name: "one that limits, on a lossy network", capacity: 40, offered: 300, background: 0.2, wantLow: 15, wantHigh: 90},
		{name: "one that does not", capacity: 1e9, offered: 300, wantLow: 290, wantHigh: maxRate},
		{name: "one that takes little", capacity: 8, offered: 300, wantLow: 4, wantHigh: 20},
		{name: "a lossy network and no limit", capacity: 1e9, offered: 300, background: 0.3, wantLow: 200, wantHigh: maxRate},
		{name: "little asked of it", capacity: 1e9, offered: 10, wantLow: startRate, wantHigh: startRate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &resolver{limit: startRate}
			w := rateEvery.Seconds()
			var lows, highs float64 = maxRate, 0
			for i := 0; i < 60; i++ {
				offered := tc.offered * w
				allowed := min(offered, r.limit*w)
				lost := max(0, allowed-tc.capacity*w) + tc.background*min(allowed, tc.capacity*w)
				r.mu.Lock()
				r.winSent, r.winLost, r.winLimited = int(allowed), int(lost), int(offered-allowed)
				r.mu.Unlock()
				r.adjust()
				if i >= 40 {
					lows, highs = min(lows, r.limit), max(highs, r.limit)
				}
			}
			if lows < tc.wantLow || highs > tc.wantHigh {
				t.Errorf("rate went between %.0f and %.0f a second, want within %.0f to %.0f", lows, highs, tc.wantLow, tc.wantHigh)
			}
		})
	}

	// Never below minRate, however much is lost.
	r := &resolver{limit: startRate}
	for i := 0; i < 50; i++ {
		r.mu.Lock()
		r.winSent, r.winLost = int(r.limit*rateEvery.Seconds()), int(r.limit*rateEvery.Seconds())
		r.mu.Unlock()
		r.adjust()
	}
	if r.limit < minRate {
		t.Errorf("rate fell to %v", r.limit)
	}
}

// TestUDPAsksAgainOverTCPWhenCutShort: an answer cut short over UDP is
// asked again over TCP of the same resolver.
func TestUDPAsksAgainOverTCPWhenCutShort(t *testing.T) {
	var ln net.Listener
	var uc *net.UDPConn
	for i := 0; ; i++ {
		var err error
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		uc, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(ln.Addr().(*net.TCPAddr).AddrPort()))
		if err == nil {
			break
		}
		ln.Close()
		if i == 20 {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { ln.Close(); uc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := uc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := answer(buf[:n], 0)
			resp[2] |= 0x02 // cut short
			uc.WriteTo(resp, from)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var l [2]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					resp := answer(q, 0)
					resp[2] |= 0x04 // the one from TCP
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...))
				}
			}()
		}
	}()

	client := NewClient(Endpoint{Scheme: SchemeUDP, Addr: uc.LocalAddr().(*net.UDPAddr).AddrPort()}, Options{})
	defer client.Close()
	for i := 0; i < 3; i++ {
		msg, id := query(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		resp, _, err := client.Exchange(ctx, msg)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := parseQuestion(resp); got.id != id || truncated(resp) || resp[2]&0x04 == 0 {
			t.Fatalf("answer %d: ID %d of %d, cut short %v, from TCP %v", i, got.id, id, truncated(resp), resp[2]&0x04 != 0)
		}
	}
}

// TestDNSAddAndStats: resolvers added while links are open are used by
// them, and the carrier reports the resolvers of all its open links.
func TestDNSAddAndStats(t *testing.T) {
	a, b := newFakeResolver(t, 0), newFakeResolver(t, 0)
	d, err := NewDNS([]string{a.addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	link, err := d.OpenLink(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st := d.Stats(); len(st) != 1 || st[0].Endpoint != a.addr() {
		t.Fatalf("stats of one resolver: %+v", st)
	}
	added, err := d.Add([]string{a.addr().String(), b.addr().String()}, map[string]string{b.addr().String(): "aaaa"})
	if err != nil || len(added) != 1 || added[0] != b.addr().String() {
		t.Fatalf("Add: %v, %v", added, err)
	}
	if _, err := d.Add([]string{"not a resolver"}, nil); err == nil {
		t.Error("Add took a bad resolver")
	}
	a.silent.Store(true)
	p := link.(*pool)
	deadline := time.Now().Add(5 * time.Second)
	for b.seen.Load() == 0 && time.Now().Before(deadline) {
		roundTrip(t, p)
	}
	if b.seen.Load() == 0 {
		t.Error("the added resolver was never asked")
	}
	if st := d.Stats(); len(st) != 2 {
		t.Errorf("stats after Add: %+v", st)
	}

	// A link opened later has both from the start; a closed one is gone.
	second, err := d.OpenLink(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	link.Close()
	if st := d.Stats(); len(st) != 2 {
		t.Errorf("stats of the second link: %+v", st)
	}
	second.Close()
	if st := d.Stats(); len(st) != 0 {
		t.Errorf("stats with no link open: %+v", st)
	}
}

// TestDNSSetOff: a resolver left out is not asked, in a link open now or
// one opened later, until it is let back in.
func TestDNSSetOff(t *testing.T) {
	a, b := newFakeResolver(t, 0), newFakeResolver(t, 0)
	d, err := NewDNS([]string{a.addr().String(), b.addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	link, err := d.OpenLink(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if err := d.SetOff([]string{b.addr().String()}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetOff([]string{"not a resolver"}); err == nil {
		t.Error("SetOff took a bad resolver")
	}
	d.SetOff([]string{b.addr().String()})
	p := link.(*pool)
	for i := 0; i < 40; i++ {
		roundTrip(t, p)
	}
	if n := b.seen.Load(); n != 0 {
		t.Errorf("the resolver left out was asked %d times", n)
	}
	off := 0
	for _, st := range d.Stats() {
		if st.Off {
			off++
			if st.Endpoint != b.addr() {
				t.Errorf("%s said to be left out", st.Endpoint)
			}
		}
	}
	if off != 1 {
		t.Errorf("%d left out in the stats", off)
	}

	later, err := d.OpenLink(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer later.Close()
	for i := 0; i < 20; i++ {
		roundTrip(t, later.(*pool))
	}
	if n := b.seen.Load(); n != 0 {
		t.Errorf("the resolver left out was asked %d times by a later link", n)
	}

	d.SetOff(nil)
	a.silent.Store(true)
	for i := 0; i < 40 && b.seen.Load() == 0; i++ {
		roundTrip(t, p)
	}
	if b.seen.Load() == 0 {
		t.Error("the resolver let back in was not asked")
	}
}
