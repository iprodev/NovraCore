// SPDX-License-Identifier: AGPL-3.0-or-later

package names

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type memory struct {
	mu     sync.Mutex
	names  map[string][]netip.Addr
	writes int
}

func (m *memory) RememberNames(host string, addrs []netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.names == nil {
		m.names = map[string][]netip.Addr{}
	}
	m.names[host] = addrs
	m.writes++
	return nil
}

func (m *memory) RecallNames(host string) []netip.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.names[host]
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, x := range s {
		out = append(out, netip.MustParseAddr(x))
	}
	return out
}

// TestOneLookupForAll: ways that ask at once share one lookup, and its
// answer serves for a while; an address is itself.
func TestOneLookupForAll(t *testing.T) {
	var asked atomic.Int32
	r := &Resolver{Ask: func(ctx context.Context, host string) ([]netip.Addr, error) {
		asked.Add(1)
		time.Sleep(100 * time.Millisecond)
		return addrs("203.0.113.7"), nil
	}}
	var wg sync.WaitGroup
	for range 15 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := r.Lookup(context.Background(), "server.example")
			if err != nil || len(got) != 1 || got[0].String() != "203.0.113.7" {
				t.Errorf("%v %v", got, err)
			}
		}()
	}
	wg.Wait()
	if _, err := r.Lookup(context.Background(), "SERVER.example"); err != nil {
		t.Fatal(err)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("looked up %d times", n)
	}
	if got, _ := r.Lookup(context.Background(), "[2001:db8::1]"); len(got) != 1 || got[0].String() != "2001:db8::1" {
		t.Errorf("an address: %v", got)
	}
	if asked.Load() != 1 {
		t.Error("an address was looked up")
	}
	r.Forget()
	r.Lookup(context.Background(), "server.example")
	if asked.Load() != 2 {
		t.Error("asked again after Forget: not")
	}
}

// TestTheLastAddressesStandIn: a lookup that fails, that is slow, or that
// gives a censor's address is stood in for by the name's last public
// addresses, kept across runs; with none known, the failure is the
// answer.
func TestTheLastAddressesStandIn(t *testing.T) {
	m := &memory{}
	var answer func() ([]netip.Addr, error)
	var mu sync.Mutex
	set := func(f func() ([]netip.Addr, error)) {
		mu.Lock()
		answer = f
		mu.Unlock()
	}
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		f := answer
		mu.Unlock()
		return f()
	}
	notFound := &net.DNSError{Err: "no such host", Name: "server.example", IsNotFound: true}
	// kept waits for the first of the addresses that are kept: who asked is answered before.
	kept := func(what string, count int, first string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			got := m.RecallNames("server.example")
			if len(got) == count && got[0].String() == first {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %v", what, got)
			}
		}
	}

	r := &Resolver{Memory: m, Ask: lookup}
	set(func() ([]netip.Addr, error) { return nil, notFound })
	if _, err := r.Lookup(context.Background(), "server.example"); !errors.Is(err, notFound) {
		t.Fatalf("nothing known: %v", err)
	}

	r = &Resolver{Memory: m, Ask: lookup}
	set(func() ([]netip.Addr, error) { return addrs("10.0.0.9", "203.0.113.7", "2001:db8:1::7"), nil })
	if got, err := r.Lookup(context.Background(), "server.example"); err != nil || len(got) != 3 {
		t.Fatalf("%v %v", got, err)
	}
	kept("kept", 2, "203.0.113.7")

	// The next run: the lookup fails.
	r = &Resolver{Memory: m, Ask: lookup}
	set(func() ([]netip.Addr, error) { return nil, notFound })
	if got, err := r.Lookup(context.Background(), "server.example"); err != nil || len(got) != 2 || got[0].String() != "203.0.113.7" {
		t.Fatalf("failed: %v %v", got, err)
	}
	// And again at once, the failure held for a moment: still.
	if got, err := r.Lookup(context.Background(), "server.example"); err != nil || len(got) != 2 {
		t.Fatalf("failed, held: %v %v", got, err)
	}

	// A censor's answer.
	r = &Resolver{Memory: m, Ask: lookup}
	set(func() ([]netip.Addr, error) { return addrs("10.10.34.36"), nil })
	if got, err := r.Lookup(context.Background(), "server.example"); err != nil || len(got) != 2 || got[0].String() != "203.0.113.7" {
		t.Fatalf("a censor's answer: %v %v", got, err)
	}

	// A slow lookup: the last addresses after patience.
	r = &Resolver{Memory: m, Ask: lookup}
	set(func() ([]netip.Addr, error) {
		time.Sleep(patience + time.Second)
		return addrs("203.0.113.8"), nil
	})
	start := time.Now()
	if got, err := r.Lookup(context.Background(), "server.example"); err != nil || got[0].String() != "203.0.113.7" || time.Since(start) > patience+500*time.Millisecond {
		t.Fatalf("slow: %v %v after %v", got, err, time.Since(start))
	}
	// Once it answers, its answer is taken and kept.
	time.Sleep(time.Second + 200*time.Millisecond)
	if got, _ := r.Lookup(context.Background(), "server.example"); got[0].String() != "203.0.113.8" {
		t.Errorf("after the slow lookup: %v", got)
	}
	kept("kept after", 1, "203.0.113.8")
	writes := m.writes
	r.Forget()
	r.Lookup(context.Background(), "server.example")
	if m.writes != writes {
		t.Error("the same addresses written again")
	}
}

// TestDialAName: over TCP, the name's other family is tried beside the
// first when the first does not answer; over UDP the first address.
func TestDialAName(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello"))
			c.Close()
		}
	}()
	port := netip.MustParseAddrPort(ln.Addr().String()).Port()
	// 192.0.2.1 never answers (TEST-NET), ::1 refuses: 127.0.0.1 is reached.
	r := &Resolver{Ask: func(context.Context, string) ([]netip.Addr, error) {
		return addrs("::1", "192.0.2.1", "127.0.0.1"), nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	c, err := r.Dial(ctx, &net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort("server.example", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := c.Read(buf); err != nil || string(buf) != "hello" {
		t.Errorf("%q %v", buf, err)
	}
	c.Close()
	t.Logf("connected in %v", time.Since(start).Round(time.Millisecond))

	r4 := &Resolver{Ask: func(context.Context, string) ([]netip.Addr, error) {
		return addrs("127.0.0.1", "::1"), nil
	}}
	u, err := r4.Dial(ctx, &net.Dialer{}, "udp", "server.example:53")
	if err != nil {
		t.Fatal(err)
	}
	if got := u.RemoteAddr().String(); got != "127.0.0.1:53" {
		t.Errorf("over UDP: %s", got)
	}
	u.Close()
	var nilR *Resolver
	if _, err := nilR.Dial(ctx, &net.Dialer{}, "tcp", ln.Addr().String()); err != nil {
		t.Errorf("no resolver, an address: %v", err)
	}
}

func itoa(n uint16) string {
	return netip.AddrPortFrom(netip.IPv4Unspecified(), n).String()[len("0.0.0.0:"):]
}
