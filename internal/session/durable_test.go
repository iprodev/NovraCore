// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gate is a way between two ends that can be made to drop everything
// without a word, as a censor does, and counts what it carried.
type gate struct {
	a, b    net.Conn // the two ends' sides
	silent  atomic.Bool
	unsaid  atomic.Bool // silent, one end is not told either that the other closed it
	carried atomic.Int64
	most    atomic.Int64 // it falls silent once so much was carried; 0: it does not
}

func newGate() *gate {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	g := &gate{a: a1, b: b1}
	pass := func(from, to net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			n, err := from.Read(buf)
			if err != nil {
				if !g.unsaid.Load() {
					to.Close()
				}
				return
			}
			if g.silent.Load() {
				continue
			}
			if most := g.most.Load(); g.carried.Add(int64(n)) > most && most > 0 {
				g.silent.Store(true)
				continue
			}
			if _, err := to.Write(buf[:n]); err != nil {
				from.Close()
				return
			}
		}
	}
	go pass(a2, b2)
	go pass(b2, a2)
	return g
}

// join adds a new way between a and b, from what each has received, as a
// hello and a welcome do.
func join(t *testing.T, a, b *durable) *gate {
	t.Helper()
	g, err := tryJoin(a, b)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func tryJoin(a, b *durable) (*gate, error) {
	g := newGate()
	ra, rb := a.hasReceived(), b.hasReceived()
	if _, err := a.attach(g.a, rb, nil, false); err != nil {
		return nil, err
	}
	if _, err := b.attach(g.b, ra, nil, false); err != nil {
		return nil, err
	}
	return g, nil
}

func quick() durableConfig {
	return durableConfig{window: 1 << 20, wayWindow: 256 << 10, ackStep: 16 << 10, ackDelay: 5 * time.Millisecond,
		pingEvery: 50 * time.Millisecond, stallMin: 200 * time.Millisecond, deadAfter: 2 * time.Second, linger: 5 * time.Second}
}

// both sends size random bytes each way at once and checks they arrive,
// while during runs beside.
func both(t *testing.T, a, b *durable, size int, during func(stop <-chan struct{})) {
	t.Helper()
	send := func(d *durable, data []byte, errs chan<- error) {
		for len(data) > 0 {
			n := min(len(data), 7000)
			if _, err := d.Write(data[:n]); err != nil {
				errs <- err
				return
			}
			data = data[n:]
		}
		errs <- nil
	}
	receive := func(d *durable, want []byte, errs chan<- error) {
		got := make([]byte, len(want))
		_, err := io.ReadFull(d, got)
		if err == nil && !bytes.Equal(got, want) {
			err = errors.New("the bytes that arrived are not the ones written")
		}
		errs <- err
	}
	ab, ba := make([]byte, size), make([]byte, size)
	rand.Read(ab)
	rand.Read(ba)
	errs := make(chan error, 4)
	go send(a, ab, errs)
	go send(b, ba, errs)
	go receive(b, ab, errs)
	go receive(a, ba, errs)
	stop := make(chan struct{})
	var beside sync.WaitGroup
	if during != nil {
		beside.Add(1)
		go func() {
			defer beside.Done()
			during(stop)
		}()
	}
	timeout := time.After(60 * time.Second)
	for range 4 {
		select {
		case err := <-errs:
			if err != nil {
				close(stop)
				t.Fatal(err)
			}
		case <-timeout:
			close(stop)
			t.Fatal("the bytes did not all arrive")
		}
	}
	close(stop)
	beside.Wait()
}

// What is written reaches the other end in order and once, both ways at
// once, while the way under it is cut and made anew again and again.
func TestDurableCarriesAcrossWays(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	defer a.Close()
	defer b.Close()
	g := join(t, a, b)
	n := 0
	both(t, a, b, 6<<20, func(stop <-chan struct{}) {
		for {
			// Cut every 15 ms, or each time the way has carried 256 KiB:
			// a fast machine moves the whole in less than five times 15 ms.
			for start := time.Now(); time.Since(start) < 15*time.Millisecond && g.carried.Load() < 256<<10; {
				select {
				case <-stop:
					return
				case <-time.After(time.Millisecond):
				}
			}
			g.a.Close() // cut
			next, err := tryJoin(a, b)
			if err != nil {
				return
			}
			g = next
			n++
		}
	})
	if n < 5 {
		t.Errorf("the way was cut only %d times", n)
	}
}

// Split, the bytes go over every way.
func TestDurableSplit(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	a.split, b.split = true, true
	defer a.Close()
	defer b.Close()
	ways := []*gate{join(t, a, b), join(t, a, b), join(t, a, b)}
	both(t, a, b, 8<<20, nil)
	for i, g := range ways {
		if c := g.carried.Load(); c < 1<<20 {
			t.Errorf("way %d carried %d bytes of 16 MiB", i, c)
		}
	}
}

// In standby the bytes go over one way; when it falls silent, the other
// takes them, soon, with what was under way.
func TestDurableStandby(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	defer a.Close()
	defer b.Close()
	first, second := join(t, a, b), join(t, a, b)
	var silentAt time.Time
	both(t, a, b, 6<<20, func(stop <-chan struct{}) {
		// Once the first way has carried a sixth of it: by the bytes, not
		// by the clock, which a fast machine outruns.
		for first.carried.Load() < 2<<20 {
			select {
			case <-stop:
				t.Error("the bytes all arrived before the first way fell silent")
				return
			case <-time.After(time.Millisecond):
			}
		}
		if second.carried.Load() > 64<<10 {
			t.Errorf("in standby the second way carried %d bytes", second.carried.Load())
		}
		silentAt = time.Now()
		first.silent.Store(true)
	})
	took := time.Since(silentAt)
	if second.carried.Load() < 1<<20 {
		t.Errorf("the second way carried %d bytes after the first fell silent", second.carried.Load())
	}
	t.Logf("the first way fell silent; all had arrived %v later", took.Round(time.Millisecond))
}

// A way that dies under the session is noticed, and the session waits
// for the next for as long as it lingers, then ends.
func TestDurableWaitsThenEnds(t *testing.T) {
	cfg := quick()
	cfg.linger = 300 * time.Millisecond
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer b.Close()
	lost := make(chan struct{}, 1)
	g := newGate()
	if _, err := a.attach(g.a, 0, func(error) { lost <- struct{}{} }, false); err != nil {
		t.Fatal(err)
	}
	if _, err := b.attach(g.b, 0, nil, false); err != nil {
		t.Fatal(err)
	}
	g.a.Close()
	select {
	case <-lost:
	case <-time.After(2 * time.Second):
		t.Fatal("the lost way was not noticed")
	}
	start := time.Now()
	_, err := a.Read(make([]byte, 1))
	if !errors.Is(err, errLingered) {
		t.Fatalf("read after the wait: %v", err)
	}
	if waited := time.Since(start); waited < 200*time.Millisecond {
		t.Errorf("ended after %v, before its wait was over", waited)
	}
}

// A way on which nothing is heard is given up, even if it never says so.
func TestDurableGivesUpASilentWay(t *testing.T) {
	a := newDurable(quick(), nil)
	defer a.Close()
	lost := make(chan struct{}, 1)
	x, y := net.Pipe()
	defer y.Close()
	go io.Copy(io.Discard, y) // takes everything, answers nothing
	if _, err := a.attach(x, 0, func(error) { lost <- struct{}{} }, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-lost:
	case <-time.After(5 * time.Second):
		t.Fatal("a silent way was kept")
	}
}

// One end closing tells the other, which reads to the end.
func TestDurableClose(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	defer b.Close()
	join(t, a, b)
	join(t, a, b)
	if _, err := a.Write([]byte("last words")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	a.Close()
	got, err := io.ReadAll(b)
	if err != nil || string(got) != "last words" {
		t.Fatalf("read %q, %v", got, err)
	}
}

// The window holds a writer back while the far end does not read.
func TestDurableWindow(t *testing.T) {
	cfg := quick()
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer a.Close()
	defer b.Close()
	join(t, a, b)
	wrote := make(chan int, 1)
	go func() {
		n := 0
		chunk := make([]byte, 32<<10)
		for n < 4*cfg.window {
			if _, err := a.Write(chunk); err != nil {
				break
			}
			n += len(chunk)
		}
		wrote <- n
	}()
	select {
	case n := <-wrote:
		t.Fatalf("wrote %d bytes with a window of %d and no reader", n, cfg.window)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := io.CopyN(io.Discard, b, int64(4*cfg.window)); err != nil {
		t.Fatal(err)
	}
	<-wrote
}

// An end that says it had more than was sent is not taken.
func TestDurableMismatch(t *testing.T) {
	a := newDurable(quick(), nil)
	defer a.Close()
	x, y := net.Pipe()
	defer y.Close()
	if _, err := a.attach(x, 10, nil, false); !errors.Is(err, errMismatch) {
		t.Fatalf("attached with 10 bytes had of none sent: %v", err)
	}
}

// A way that joins says what its end had when it set out; meanwhile that
// end read more and said so on the way it had. The far end has at least
// what it read: the way joins, and nothing is sent again from before it.
func TestDurableJoinsBehindWhatWasRead(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	defer a.Close()
	defer b.Close()
	join(t, a, b)
	data := bytes.Repeat([]byte("n"), 256<<10)
	go a.Write(data)
	got := make([]byte, len(data))
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatal(err)
	}
	// What b said it read reaches a.
	deadline := time.Now().Add(5 * time.Second)
	for {
		a.mu.Lock()
		acked := a.acked
		a.mu.Unlock()
		if acked == uint64(len(data)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a heard b read %d of %d bytes", acked, len(data))
		}
		time.Sleep(5 * time.Millisecond)
	}
	x, y := net.Pipe()
	defer y.Close()
	w, err := a.attach(x, 64<<10, nil, false)
	if err != nil {
		t.Fatalf("a way that set out when b had 64 KiB, after b read all: %v", err)
	}
	defer a.leave(w)
	a.mu.Lock()
	peerHas, resend := a.peerHas, len(a.resend)
	a.mu.Unlock()
	if peerHas != uint64(len(data)) || resend != 0 {
		t.Errorf("b is taken to have %d bytes, with %d spans to send again", peerHas, resend)
	}
}

// delayedJoin adds a way between a and b that waits delay before passing
// each piece on, and returns what it carried: a slower way.
func delayedJoin(t *testing.T, a, b *durable, delay time.Duration) *atomic.Int64 {
	t.Helper()
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	var carried atomic.Int64
	pass := func(from, to net.Conn) {
		buf := make([]byte, 4<<10)
		for {
			n, err := from.Read(buf)
			if err != nil {
				to.Close()
				return
			}
			time.Sleep(delay)
			carried.Add(int64(n))
			if _, err := to.Write(buf[:n]); err != nil {
				from.Close()
				return
			}
		}
	}
	go pass(a2, b2)
	go pass(b2, a2)
	ra, rb := a.hasReceived(), b.hasReceived()
	if _, err := a.attach(a1, rb, nil, false); err != nil {
		t.Fatal(err)
	}
	if _, err := b.attach(b1, ra, nil, false); err != nil {
		t.Fatal(err)
	}
	return &carried
}

// joinWay adds a way between a and b that waits delay before passing each
// piece on, over DNS if last. It returns what the way carried, and a
// switch that, on, holds what it carries back until it is off again, as a
// way blocked for a while.
func joinWay(t *testing.T, a, b *durable, delay time.Duration, last bool) (*atomic.Int64, *atomic.Bool) {
	t.Helper()
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	var (
		carried atomic.Int64
		held    atomic.Bool
	)
	pass := func(from, to net.Conn) {
		pieces := make(chan []byte, 1<<12)
		go func() {
			defer close(pieces)
			for {
				buf := make([]byte, 4<<10)
				n, err := from.Read(buf)
				if err != nil {
					return
				}
				time.Sleep(delay)
				pieces <- buf[:n]
			}
		}()
		for p := range pieces {
			for held.Load() {
				time.Sleep(5 * time.Millisecond)
			}
			carried.Add(int64(len(p)))
			if _, err := to.Write(p); err != nil {
				from.Close()
				return
			}
		}
		to.Close()
	}
	go pass(a2, b2)
	go pass(b2, a2)
	ra, rb := a.hasReceived(), b.hasReceived()
	if _, err := a.attach(a1, rb, nil, last); err != nil {
		t.Fatal(err)
	}
	if _, err := b.attach(b1, ra, nil, last); err != nil {
		t.Fatal(err)
	}
	return &carried, &held
}

// A session carried by a slow way goes over to a much faster one that
// joins it, as when the way over TLS comes back beside the one over DNS.
func TestDurableMovesToAFasterWay(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	defer a.Close()
	defer b.Close()
	slow := delayedJoin(t, a, b, 80*time.Millisecond)
	time.Sleep(500 * time.Millisecond) // its round trip is measured
	fast := delayedJoin(t, a, b, 0)
	time.Sleep(500 * time.Millisecond)
	s0, f0 := slow.Load(), fast.Load()
	start := time.Now()
	both(t, a, b, 2<<20, nil)
	s, f := slow.Load()-s0, fast.Load()-f0
	t.Logf("2 MiB each way in %v: the slow way carried %d bytes, the fast %d", time.Since(start).Round(time.Millisecond), s, f)
	if s > (f+s)/10 {
		t.Errorf("the slow way carried %d bytes of %d", s, f+s)
	}
}

// Split, a way much slower than the others is left out, as its bytes
// would keep theirs waiting; ways alike all carry.
func TestDurableSplitLeavesASlowWayOut(t *testing.T) {
	cfg := quick()
	cfg.wayWindow = 4 << 20
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer a.Close()
	defer b.Close()
	a.setSplit(true)
	b.setSplit(true)
	fast1 := delayedJoin(t, a, b, 0)
	fast2 := delayedJoin(t, a, b, 0)
	slow := delayedJoin(t, a, b, 80*time.Millisecond)
	time.Sleep(500 * time.Millisecond)
	s0 := slow.Load()
	start := time.Now()
	both(t, a, b, 4<<20, nil)
	took := time.Since(start)
	s := slow.Load() - s0
	t.Logf("4 MiB each way in %v: the fast ways carried %d and %d bytes, the slow %d", took.Round(time.Millisecond), fast1.Load(), fast2.Load(), s)
	if s > 64<<10 {
		t.Errorf("the slow way carried %d bytes", s)
	}
	if fast1.Load() < 1<<20 || fast2.Load() < 1<<20 {
		t.Errorf("the fast ways did not both carry: %d and %d", fast1.Load(), fast2.Load())
	}
}

// A way over DNS carries the session's bytes only while no other way
// answers, however much sooner it answers: a way over TLS that joins it
// takes them at once, and keeps them, though it is much slower.
func TestDurableKeepsDNSLast(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	defer a.Close()
	defer b.Close()
	dns, _ := joinWay(t, a, b, 0, true)
	time.Sleep(300 * time.Millisecond) // its round trip is measured
	tls, _ := joinWay(t, a, b, 60*time.Millisecond, false)
	time.Sleep(time.Second) // so is this one's, much longer

	a.mu.Lock()
	dnsRTT, tlsRTT := a.ways[0].base(), a.ways[1].base()
	a.mu.Unlock()
	if !muchSooner(dnsRTT, tlsRTT) {
		t.Fatalf("DNS answers in %v and TLS in %v: not much sooner", dnsRTT, tlsRTT)
	}
	d0, t0 := dns.Load(), tls.Load()
	both(t, a, b, 64<<10, nil)
	d, tl := dns.Load()-d0, tls.Load()-t0
	t.Logf("DNS answering in %v beside TLS in %v: TLS carried %d bytes, DNS %d", dnsRTT, tlsRTT, tl, d)
	if d > 8<<10 {
		t.Errorf("with TLS answering, DNS carried %d bytes", d)
	}
}

// A way over TLS whose ping waits behind what it carries, while that
// still arrives, is not passed over for the way over DNS beside it.
func TestDurableKeepsABusyWayBesideDNS(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	defer a.Close()
	defer b.Close()
	dns, _ := joinWay(t, a, b, 0, true)
	tls, _ := joinWay(t, a, b, 20*time.Millisecond, false)
	time.Sleep(300 * time.Millisecond)
	d0, t0 := dns.Load(), tls.Load()
	start := time.Now()
	both(t, a, b, 512<<10, nil)
	d, tl := dns.Load()-d0, tls.Load()-t0
	t.Logf("512 KiB each way in %v over a busy TLS: TLS carried %d bytes, DNS %d", time.Since(start).Round(time.Millisecond), tl, d)
	if d > 32<<10 {
		t.Errorf("DNS carried %d bytes", d)
	}
}

// When the way over TLS is blocked, the way over DNS carries the session;
// when TLS answers again, it takes the session's bytes back.
func TestDurableFallsBackToDNS(t *testing.T) {
	cfg := quick()
	cfg.deadAfter = 30 * time.Second // the blocked way is passed over, not given up
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer a.Close()
	defer b.Close()
	tls, cut := joinWay(t, a, b, 0, false)
	dns, _ := joinWay(t, a, b, 0, true)
	time.Sleep(300 * time.Millisecond)

	cut.Store(true)
	d0 := dns.Load()
	start := time.Now()
	both(t, a, b, 256<<10, nil)
	d := dns.Load() - d0
	t.Logf("TLS blocked: DNS carried %d bytes in %v", d, time.Since(start).Round(time.Millisecond))
	if d < 256<<10 {
		t.Errorf("with TLS blocked, DNS carried only %d bytes", d)
	}

	cut.Store(false)
	time.Sleep(500 * time.Millisecond) // TLS answers its ping again
	d0, t0 := dns.Load(), tls.Load()
	both(t, a, b, 1<<20, nil)
	d, tl := dns.Load()-d0, tls.Load()-t0
	t.Logf("TLS back: TLS carried %d bytes, DNS %d", tl, d)
	if d > 64<<10 {
		t.Errorf("with TLS answering again, DNS carried %d bytes", d)
	}
}

// Split, a way over DNS is left out while another answers, however soon
// it answers.
func TestDurableSplitLeavesDNSOut(t *testing.T) {
	cfg := quick()
	cfg.wayWindow = 4 << 20
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer a.Close()
	defer b.Close()
	a.setSplit(true)
	b.setSplit(true)
	dns, _ := joinWay(t, a, b, 0, true)
	tls1, _ := joinWay(t, a, b, 10*time.Millisecond, false)
	tls2, _ := joinWay(t, a, b, 10*time.Millisecond, false)
	time.Sleep(500 * time.Millisecond)
	d0 := dns.Load()
	both(t, a, b, 2<<20, nil)
	d := dns.Load() - d0
	t.Logf("split: the ways over TLS carried %d and %d bytes, DNS %d", tls1.Load(), tls2.Load(), d)
	if d > 64<<10 {
		t.Errorf("DNS carried %d bytes", d)
	}
}

// A way's quiet pings do not come like a clock's ticks: each waits
// somewhat more or less than the interval. The server's first ping waits
// a moment, unless the session is split; the client's goes at once.
func TestPingsAreSpread(t *testing.T) {
	d := newDurable(clientDurable, slog.New(slog.DiscardHandler))
	w := &way{}
	now := time.Now()
	w.began = now.Add(-time.Hour) // no longer young
	seen := map[time.Duration]bool{}
	for range 50 {
		d.spreadPing(w)
		every := d.pingAfter(w, now)
		if every < 6*time.Second || every > 14*time.Second {
			t.Fatalf("a ping after %v, of every %v", every, clientDurable.pingEvery)
		}
		seen[every.Round(100*time.Millisecond)] = true
	}
	if len(seen) < 10 {
		t.Errorf("the pings wait %d different times, of 50", len(seen))
	}

	srv := newDurable(serverDurable, slog.New(slog.DiscardHandler))
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go io.Copy(io.Discard, b)
	sw, err := srv.attachWay(a, 0, wayOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if wait := time.Until(sw.firstPing); wait < 900*time.Millisecond || wait > 4*time.Second {
		t.Errorf("the server's first ping waits %v", wait)
	}
	split := newDurable(serverDurable, slog.New(slog.DiscardHandler))
	split.split = true
	c, e := net.Pipe()
	defer c.Close()
	defer e.Close()
	go io.Copy(io.Discard, e)
	pw, err := split.attachWay(c, 0, wayOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if wait := time.Until(pw.firstPing); wait > 0 {
		t.Errorf("split, the server's first ping waits %v", wait)
	}
	srv.Close()
	split.Close()
}

// Two ways, each passed over in its turn, one of them for another taken in
// its place: the first that answers again carries the session, whichever
// carried it last. (It stood still for half a minute, both its ways
// answering.)
func TestDurableGoesOnOverTheFirstToAnswerAgain(t *testing.T) {
	server := serverDurable
	server.firstPing = [2]time.Duration{} // pinged as they are made, not in the middle of this
	a, b := newDurable(clientDurable, nil), newDurable(server, nil)
	defer a.Close()
	defer b.Close()
	joinWay(t, a, b, 0, false)
	both(t, a, b, 64<<10, nil)
	first := b.ways[0]
	_, silent := joinWay(t, a, b, 0, false)
	b.mu.Lock()
	second := b.ways[1]
	b.passOver(first) // the client took the second in its place
	b.primary = second
	b.mu.Unlock()
	both(t, a, b, 64<<10, nil)

	// The second is late with an answer, and the first is the best there is.
	silent.Store(true)
	b.mu.Lock()
	b.passOver(second)
	b.primary = first
	second.pingNow = true
	b.mu.Unlock()
	second.kick()
	time.Sleep(100 * time.Millisecond)
	silent.Store(false)
	began := time.Now()
	both(t, a, b, 64<<10, nil)
	if took := time.Since(began); took > time.Second {
		t.Errorf("the session went on only after %v", took)
	}
}

// instead adds a new way in the place of the one that carried the session, as
// the end that found that one silent says.
func instead(t *testing.T, a, b *durable) (g *gate, atA, atB *way) {
	t.Helper()
	g = newGate()
	ra, rb := a.hasReceived(), b.hasReceived()
	atA, err := a.attachWay(g.a, rb, wayOptions{instead: true})
	if err != nil {
		t.Fatal(err)
	}
	if atB, err = b.attachWay(g.b, ra, wayOptions{instead: true}); err != nil {
		t.Fatal(err)
	}
	return g, atA, atB
}

// A way of short connections comes where the network stops each after few packets: what is
// under way on the others then goes on it at once, though none of them was found silent yet.
func TestAWayOfShortConnectionsTakesWhatIsUnderWay(t *testing.T) {
	a, b := newDurable(clientDurable, nil), newDurable(serverDurable, nil)
	defer a.Close()
	defer b.Close()
	first := join(t, a, b)
	both(t, a, b, 64<<10, nil)
	first.silent.Store(true)
	said := []byte("said on a connection that was stopped")
	for _, d := range []*durable{a, b} {
		if _, err := d.Write(said); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	g := newGate()
	ra, rb := a.hasReceived(), b.hasReceived()
	if _, err := a.attachWay(g.a, rb, wayOptions{short: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.attachWay(g.b, ra, wayOptions{short: true}); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	for _, d := range []*durable{a, b} {
		p := make([]byte, len(said))
		if _, err := io.ReadFull(d, p); err != nil || !bytes.Equal(p, said) {
			t.Fatalf("read %q, %v", p, err)
		}
	}
	if took := time.Since(began); took > 300*time.Millisecond {
		t.Errorf("what was under way came after %v", took)
	}
}

// Two ways of short connections came one after the other, the second in the place of the
// first, and was let go again: the first has the session, and keeps it as a whole
// connection joins it that the network stops at once.
func TestAWayThatWasPassedOverIsAsked(t *testing.T) {
	a, b := newDurable(clientDurable, nil), newDurable(serverDurable, nil)
	defer a.Close()
	defer b.Close()
	add := func(o wayOptions) (g *gate, atA *way) {
		g = newGate()
		ra, rb := a.hasReceived(), b.hasReceived()
		atA, err := a.attachWay(g.a, rb, o)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.attachWay(g.b, ra, o); err != nil {
			t.Fatal(err)
		}
		return g, atA
	}
	add(wayOptions{short: true, leaves: true})
	both(t, a, b, 64<<10, nil)
	_, second := add(wayOptions{short: true, leaves: true, instead: true})
	a.retire(second)
	both(t, a, b, 64<<10, nil)
	time.Sleep(200 * time.Millisecond)
	whole, _ := add(wayOptions{leaves: true})
	whole.silent.Store(true)
	began := time.Now()
	both(t, a, b, 64<<10, nil)
	if took := time.Since(began); took > 500*time.Millisecond {
		t.Errorf("what was asked was answered only after %v", took)
	}
}

// What an end puts on a way that was passed over, there being no other then,
// goes again on the next, at once: not when the first is given up, which at the
// server is over a minute later. The way that took the first's place is let go
// before the next comes, as when the connections of two chains are made again
// side by side after a network stopped them all.
func TestDurableSendsAgainWhatWentOnAStoppedWay(t *testing.T) {
	cfg := quick()
	cfg.deadAfter = time.Minute
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer a.Close()
	defer b.Close()
	first := join(t, a, b)
	both(t, a, b, 64<<10, nil)
	first.silent.Store(true)
	_, second, _ := instead(t, a, b)
	both(t, a, b, 64<<10, nil)
	a.leave(second)
	time.Sleep(100 * time.Millisecond)
	// Each end has the first alone now, and writes.
	said := []byte("said while no way answered")
	for _, d := range []*durable{a, b} {
		if _, err := d.Write(said); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	join(t, a, b)
	began := time.Now()
	for name, d := range map[string]*durable{"the first end": a, "the second": b} {
		got := make(chan error, 1)
		go func() {
			p := make([]byte, len(said))
			_, err := io.ReadFull(d, p)
			if err == nil && !bytes.Equal(p, said) {
				err = errors.New("other bytes came")
			}
			got <- err
		}()
		select {
		case err := <-got:
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s did not get, in 5 s, what the other sent on the stopped way", name)
		}
	}
	t.Logf("it came %v after the next way did", time.Since(began).Round(time.Millisecond))
}

// Whether any way of a session answers is what tells a way that joins it that
// it comes in the place of the others, which the far end may not know yet.
func TestDurableKnowsWhetherAWayAnswers(t *testing.T) {
	cfg := quick()
	cfg.deadAfter = time.Minute
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer a.Close()
	defer b.Close()
	if a.answered() {
		t.Error("a session with no way yet is said to have one that answers")
	}
	g := join(t, a, b)
	both(t, a, b, 64<<10, nil)
	if !a.answered() {
		t.Error("the way answers, and is said not to")
	}
	g.silent.Store(true)
	time.Sleep(silentAfterWord + 500*time.Millisecond) // pinged every 50 ms
	if a.answered() {
		t.Error("the way has not answered for two seconds, and is said to")
	}
	join(t, a, b)
	if !a.answered() {
		t.Error("another way joined, and none is said to answer")
	}
}

// The network stops a connection as the client lets it go for another, so that the server is
// not told: what the server says goes on where the client's bytes come as soon as those do,
// and what was under way there too; and of the ways there are it goes on none that was not
// heard of for a while, however quick that was.
func TestTheServerGoesWhereTheClientDoes(t *testing.T) {
	a, b := newDurable(clientDurable, nil), newDurable(serverDurable, nil)
	defer a.Close()
	defer b.Close()
	add := func() (g *gate, atA *way) {
		g = newGate()
		ra, rb := a.hasReceived(), b.hasReceived()
		o := wayOptions{leaves: true}
		atA, err := a.attachWay(g.a, rb, o)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.attachWay(g.b, ra, o); err != nil {
			t.Fatal(err)
		}
		return g, atA
	}
	// says has the client ask, and is how long the answer takes, which the server begins to
	// write after it heard.
	says := func(what string) time.Duration {
		t.Helper()
		began := time.Now()
		p := []byte(what)
		if _, err := a.Write(p); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(b, make([]byte, len(p))); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Write(p); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(p))
		if _, err := io.ReadFull(a, got); err != nil || string(got) != what {
			t.Fatalf("%q came, %v", got, err)
		}
		return time.Since(began)
	}
	first, atFirst := add()
	both(t, a, b, 64<<10, nil)
	says("one")
	// Stopped, and let go at once: what the server says on it meanwhile is lost.
	first.unsaid.Store(true)
	first.silent.Store(true)
	time.Sleep(20 * time.Millisecond)
	_, atSecond := add()
	a.leave(atFirst)
	lost := []byte("said on the one that was let go")
	if _, err := b.Write(lost); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	began := time.Now()
	if _, err := a.Write([]byte("two")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(a, make([]byte, len(lost))); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > 200*time.Millisecond {
		t.Errorf("what went on the way that was let go came %v after the client was heard on the other", took)
	}
	if _, err := io.ReadFull(b, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	// One after another is let go so, of which the server is told nothing.
	for range 4 {
		gone, atGone := add()
		says("on a new one")
		time.Sleep(50 * time.Millisecond)
		gone.unsaid.Store(true)
		gone.silent.Store(true)
		a.leave(atGone)
	}
	time.Sleep(1200 * time.Millisecond)
	says("on the second again")
	a.leave(atSecond)
	add()
	if took := says("and on the last"); took > 200*time.Millisecond {
		t.Errorf("what was asked on the last way was answered after %v", took)
	}
}

// A way that is being tried, by what the client asked it to be filled with, does not take the
// session from a way over DNS before all of that came: the network may stop it a moment
// later. What is asked meanwhile is answered over DNS, at both ends, and over the way once it
// is known to carry; and at once over one that is not tried, as an older client's.
func TestAWayThatIsTriedLeavesTheSessionToDNS(t *testing.T) {
	a, b := newDurable(clientDurable, nil), newDurable(serverDurable, nil)
	defer a.Close()
	defer b.Close()
	add := func(ask uint32, last bool, most int64) (g *gate, atA, atB *way) {
		g = newGate()
		g.most.Store(most)
		ra, rb := a.hasReceived(), b.hasReceived()
		o := wayOptions{leaves: true, pads: !last, fills: !last, last: last}
		ofB := o
		ofB.mayAsk = !last
		o.ask = ask
		atB, err := b.attachWay(g.b, ra, ofB)
		if err != nil {
			t.Fatal(err)
		}
		if atA, err = a.attachWay(g.a, rb, o); err != nil {
			t.Fatal(err)
		}
		return g, atA, atB
	}
	primary := func(d *durable) *way {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.primary
	}
	ask := func(what string) (took time.Duration) {
		t.Helper()
		began := time.Now()
		for _, d := range [][2]*durable{{a, b}, {b, a}} {
			if _, err := d[0].Write([]byte(what)); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(what))
			if _, err := io.ReadFull(d[1], got); err != nil || string(got) != what {
				t.Fatalf("%q came, %v", got, err)
			}
		}
		return time.Since(began)
	}
	_, dnsA, dnsB := add(0, true, 0)
	ask("over DNS")

	// One the network stops after 20 KB, before the 64 it was to bring.
	_, stopped, _ := add(64<<10, false, 20<<10)
	var most time.Duration
	for range 20 {
		most = max(most, ask("while a way is tried that is stopped"))
		time.Sleep(20 * time.Millisecond)
	}
	if most > 200*time.Millisecond {
		t.Errorf("what was asked while a way was tried was answered after %v", most)
	}
	if primary(a) != dnsA || primary(b) != dnsB {
		t.Errorf("a way that was being tried has the session: at the client %v, at the server %v", primary(a) != dnsA, primary(b) != dnsB)
	}
	a.leave(stopped)

	// One that carries.
	goesOver := func(what string, atA, atB *way) {
		t.Helper()
		for end := time.Now().Add(time.Second); primary(a) != atA || primary(b) != atB; time.Sleep(5 * time.Millisecond) {
			if ask(what); time.Now().After(end) {
				t.Fatalf("%s: the session does not go over it: at the client %v, at the server %v", what, primary(a) == atA, primary(b) == atB)
			}
		}
	}
	_, atA, atB := add(64<<10, false, 0)
	goesOver("one that carries", atA, atB)

	// And one that is not tried, the server knowing only that it may be.
	a.leave(atA)
	b.leave(atB)
	ask("over DNS again")
	_, atA, atB = add(0, false, 0)
	goesOver("one that is not tried", atA, atB)

	// One whose filling takes long is taken by who tries it.
	a.leave(atA)
	b.leave(atB)
	ask("over DNS once more")
	_, atA, _ = add(64<<10, false, 10<<10)
	if primary(a) == atA {
		t.Error("one that is being tried has the session")
	}
	if a.inUse(atA); primary(a) != atA {
		t.Error("one that is taken for one that carries does not have the session")
	}
}

// A way is given up after as long a silence as its kind may have and be well after it.
func TestHowLongAWayMayBeSilent(t *testing.T) {
	d := newDurable(clientDurable, nil)
	for _, tc := range []struct {
		name string
		way  way
		want time.Duration
	}{
		{"any", way{}, 25 * time.Second},
		{"over DNS, where no resolver may answer for half a minute", way{last: true}, 45 * time.Second},
		{"of short connections", way{short: true}, 90 * time.Second},
	} {
		if got := d.deadAfter(&tc.way); got != tc.want {
			t.Errorf("%s: %v, not %v", tc.name, got, tc.want)
		}
	}
	if server := newDurable(serverDurable, nil); server.deadAfter(&way{last: true}) <= d.deadAfter(&way{last: true}) {
		t.Error("the server gives a way over DNS up no later than the client")
	}
}
