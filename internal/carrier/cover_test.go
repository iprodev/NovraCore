// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestRateLimit(t *testing.T) {
	// The bucket itself, with the clock in hand.
	r := newService("test")
	t0 := time.Now()
	for i := 0; i < 10*bucket; i++ {
		if !r.allow(t0, 10) {
			t.Fatalf("query %d of a burst of %d seconds' worth refused", i, bucket)
		}
	}
	if r.allow(t0, 10) {
		t.Error("one more query in the same instant allowed")
	}
	if !r.allow(t0.Add(100*time.Millisecond), 10) || r.allow(t0.Add(100*time.Millisecond), 10) {
		t.Error("a tenth of a second should allow exactly one more")
	}
	allowed := 0
	for i := 0; i < 100; i++ {
		if r.allow(t0.Add(time.Minute), 10) {
			allowed++
		}
	}
	if allowed != 10*bucket {
		t.Errorf("after a long pause %d queries allowed at once, want %d", allowed, 10*bucket)
	}
	// With no rate set, the service's own budget: startRate a second.
	own := newService("own")
	allowed = 0
	for i := 0; i < 1000; i++ {
		if own.allow(t0, 0) {
			allowed++
		}
	}
	if allowed != startRate*bucket {
		t.Errorf("a new service let %d queries through at once, want %d", allowed, startRate*bucket)
	}
	// One that banned the device here, at 40 a second: 20 a second, and
	// half a second's worth at once.
	once := newService("once")
	once.remember(40, t0.Add(-time.Hour), t0)
	allowed = 0
	for i := 0; i < 100; i++ {
		if once.allow(t0, 0) {
			allowed++
		}
	}
	if allowed != 10 {
		t.Errorf("a service that banned the device here let %d queries through at once, want 10", allowed)
	}

	// And in a pool: what is over the limit waits for it, and so reaches
	// the resolver at its pace.
	f := newFakeResolver(t, 0)
	p := newPool([]Endpoint{f.addr()}, poolConfig{fanout: 1, timeout: 300 * time.Millisecond, rate: 20, log: discardLogger()})
	defer p.Close()
	go func() {
		for i := 0; i < 200; i++ {
			msg, _ := query(t)
			if _, err := p.WriteTo(msg, nil); err != nil {
				return
			}
		}
	}()
	time.Sleep(time.Second)
	if n := f.seen.Load(); n < 20*bucket+16 || n > 20*bucket+23 {
		t.Errorf("resolver saw %d queries in a second at a limit of 20 a second, %d seconds' worth at once", n, bucket)
	}
}

func TestCoverTraffic(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var mu sync.Mutex
	var seen []dnsmessage.Question
	plain := true // recursion desired, one question, EDNS(0)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, _ := p.Start(buf[:n])
			qs, _ := p.AllQuestions()
			p.SkipAllAnswers()
			p.SkipAllAuthorities()
			opt, err := p.AdditionalHeader()
			mu.Lock()
			if len(qs) != 1 || !h.RecursionDesired || err != nil || opt.Type != dnsmessage.TypeOPT {
				plain = false
			} else {
				seen = append(seen, qs[0])
			}
			mu.Unlock()
			conn.WriteTo(answer(buf[:n], 0), from)
		}
	}()

	cover, err := newCoverConfig(coverOptions{EveryMS: 20, Names: []string{"a.example", "B.example."}})
	if err != nil {
		t.Fatal(err)
	}
	e := Endpoint{Scheme: SchemeUDP, Addr: conn.LocalAddr().(*net.UDPAddr).AddrPort()}
	p := newPool([]Endpoint{e}, poolConfig{fanout: 1, timeout: 300 * time.Millisecond, cover: cover, rate: 1000, log: discardLogger()})
	time.Sleep(400 * time.Millisecond)

	stats := p.Stats()[0]
	if stats.Cover < 8 || stats.Sent != 0 || stats.Answered != 0 || stats.Loss != 0 {
		t.Errorf("after 400 ms of cover traffic every 20 ms: %+v", stats)
	}
	mu.Lock()
	names, types := map[string]bool{}, map[dnsmessage.Type]bool{}
	for _, q := range seen {
		names[q.Name.String()] = true
		types[q.Type] = true
	}
	if !plain || len(seen) < 8 || len(names) != 2 || !names["a.example."] || !names["b.example."] {
		t.Errorf("resolver saw %d lookups of %v (plain: %v)", len(seen), names, plain)
	}
	for typ := range types {
		if typ != dnsmessage.TypeA && typ != dnsmessage.TypeAAAA && typ != dnsmessage.TypeHTTPS {
			t.Errorf("cover lookup of type %v", typ)
		}
	}
	mu.Unlock()

	// Answers to cover lookups are not handed to the layer above.
	p.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, _, err := p.ReadFrom(make([]byte, 512)); err == nil {
		t.Errorf("read %d bytes of a cover answer", n)
	}

	closed := make(chan struct{})
	go func() { p.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not stop the cover traffic")
	}
}
