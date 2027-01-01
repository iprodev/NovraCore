// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/scan"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// blackHole is an address nothing over TCP is answered at, as on a silent network: its queue
// of connections is full. Once open, it takes them, and passes each on to another address.
func blackHole(t *testing.T) (addr string, open func(to string)) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "hole")
	ln, err := net.FileListener(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	addr = ln.Addr().String()
	filled := false
	for range 8 { // until one is not taken
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			filled = true
			break
		}
		t.Cleanup(func() { c.Close() })
	}
	if !filled {
		t.Skip("this system takes connections beyond its queue")
	}
	return addr, func(to string) {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				s, err := net.Dial("tcp", to)
				if err != nil {
					c.Close()
					continue
				}
				go func() { io.Copy(s, c); s.Close() }()
				go func() { io.Copy(c, s); c.Close() }()
			}
		}()
	}
}

// silentBench is an engine on a network at which none of the ways of a server is answered,
// in Iran, where a resolver inside the country is.
type silentBench struct {
	*kindsBench
	e     *Engine
	log   *lockedLog
	open  func(way string) // tls, xhttp or ssh
	asked *atomic.Int64    // the resolver inside, how often
	on    atomic.Pointer[netLook]
}

func newSilentBench(t *testing.T, ctx context.Context) *silentBench {
	t.Helper()
	b := &silentBench{kindsBench: newKindsBench(t, ctx, 0, false), log: &lockedLog{}, asked: new(atomic.Int64)}
	if err := b.kindsBench.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	opens := map[string]func(){}
	for way, at := range map[string]int{"tls": b.tlsAt, "xhttp": b.xAt, "ssh": b.sshAt} {
		addr, open := blackHole(t)
		to := map[string]*lineWay{"tls": b.tls, "xhttp": b.x, "ssh": b.ssh}[way].addr()
		b.p.Chains[at] = through(t, b.p.Chains[at], addr)
		opens[way] = func() { open(to) }
	}
	b.open = func(way string) { opens[way]() }
	inside := []carrier.Endpoint{}
	for _, r := range []string{refusingResolver(t), func() string { a, _ := silentAt(t); return a }()} {
		list, err := scan.ParseTargets(strings.NewReader(r), 2)
		if err != nil {
			t.Fatal(err)
		}
		inside = append(inside, list...)
	}
	b.on.Store(&netLook{name: "mobile 432-35"})
	first := lookOf("mobile 432-35", "192.0.2.10", "")
	b.on.Store(&first)
	b.e = New(Config{Registry: builtin.Registry(), Logger: slog.New(slog.NewTextHandler(b.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Memory:  &helloMemory{hintMemory: hintMemory{hints: map[string]relay.Hints{}, places: map[string]relay.Place{}}},
		Network: func() string { return b.on.Load().name },
		look:    func() netLook { return *b.on.Load() },
		inside:  func() []carrier.Endpoint { b.asked.Add(1); return inside }})
	b.e.raceAfter = 200 * time.Millisecond
	ectx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { b.e.Run(ectx); close(stopped) }()
	t.Cleanup(func() { stop(); <-stopped })
	return b
}

// begins has it connect, for as long as it takes.
func (b *silentBench) begins(t *testing.T) {
	t.Helper()
	if err := b.e.Connect(b.ctx, b.p, b.settings, ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
}

// until waits for is, for most.
func (b *silentBench) until(t *testing.T, what string, most time.Duration, is func() bool) time.Duration {
	t.Helper()
	began := time.Now()
	for !is() {
		if time.Since(began) > most {
			t.Fatalf("%s: not within %v\n%s", what, most, b.log)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return time.Since(began)
}

func (b *silentBench) lines(of string) int { return strings.Count(b.log.String(), of) }

// On a network on which nothing is answered one round follows another, none of them longer
// than a try is waited for that nobody answers, and what is hidden from it is none of them.
// The status says that it is the way out of the country that is closed, the resolvers inside
// it being asked once; no way counts as one that failed; and as soon as one is answered it
// connects, and nothing is said of the network any more.
func TestASilentNetworkAndThenOneWay(t *testing.T) {
	was := nothingMost
	t.Cleanup(func() { setKnobs(func() { nothingMost = was }) })
	setKnobs(func() { nothingMost = 800 * time.Millisecond })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := newSilentBench(t, ctx)
	b.begins(t)
	began := time.Now()
	b.until(t, "three rounds", 15*time.Second, func() bool { return b.lines(`msg="trying again"`) >= 3 })
	// Each: three ways 200 ms apart, and the last given up 800 ms after. Before the third is
	// over there is a pause of a second.
	if took := time.Since(began); took > 7*time.Second {
		t.Errorf("three rounds took %v", took)
	}
	b.until(t, "what the status says", 5*time.Second, func() bool { return b.e.Status().Silent == SilentOutside })
	if n := b.asked.Load(); n != 1 {
		t.Errorf("the resolvers inside were asked %d times", n)
	}
	if text := b.log.String(); strings.Count(text, "asked=2 answered=1") != 1 {
		t.Errorf("the log says nothing of it, or too much:\n%s", text)
	}
	for i, c := range b.p.Chains {
		if w := b.e.tally("mobile 432-35", c, time.Now()).weight(); w != 0 {
			t.Errorf("chain %d counts %v", i, w)
		}
	}
	b.e.untold.mu.Lock()
	kept := len(b.e.untold.list)
	b.e.untold.mu.Unlock()
	if kept != 3 {
		t.Errorf("%d tries are kept to be told, of three ways", kept)
	}
	// The log has each way's lines of the first round, and of the others one line each.
	if tried, failed, again := b.lines(`msg="trying a chain"`), b.lines(`msg="chain failed"`), b.lines(`msg="nobody answered these ways in this round either" ways=3`); tried != 3 || failed != 3 || again < 2 {
		t.Errorf("%d ways tried, %d that failed and %d rounds that came to the same are in the log\n%s", tried, failed, again, b.log)
	}
	b.open("ssh")
	took := b.until(t, "connected", 10*time.Second, func() bool { return b.e.Status().State == StateConnected })
	connected := regexp.MustCompile(`msg=connected .* chain="relay > ssh > direct" socks5=\S+ on=mobile operator=432-35\n`)
	b.until(t, "the line of it", time.Second, func() bool { return connected.MatchString(b.log.String()) })
	if text := b.log.String(); strings.Count(text, `msg="trying a chain"`) != 4 {
		t.Errorf("the log of what was answered and connected:\n%s", text)
	}
	t.Logf("connected over %s %v after it was answered", b.e.Status().Chain, took.Round(10*time.Millisecond))
	if s := b.e.Status(); s.Silent != "" || !strings.Contains(s.Chain, "ssh") {
		t.Errorf("the status: %+v", s)
	}
}

// What programs ask for while no way is connected, of the SOCKS5 proxy and the HTTP one, is one
// line of the log for all of it, said at the latest as one connects.
func TestWhatIsAskedForWhileNotConnectedIsOneLine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := newSilentBench(t, ctx)
	b.settings.HTTP.Listen = "127.0.0.1:0"
	b.begins(t)
	b.until(t, "the proxies", 5*time.Second, func() bool { s := b.e.Status(); return s.SOCKS5 != "" && s.HTTP != "" })
	s := b.e.Status()
	for range 4 {
		for _, to := range []string{"a.test:443", "b.test:443", "203.0.113.7:5222"} {
			c, err := net.Dial("tcp", s.SOCKS5)
			if err != nil {
				t.Fatal(err)
			}
			if dst, _ := transport.ParseAddress(to); socks5.Connect(c, dst) == nil {
				t.Errorf("%s was reached", to)
			}
			c.Close()
		}
		c, err := net.Dial("tcp", s.HTTP)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "CONNECT c.test:443 HTTP/1.1\r\nHost: c.test:443\r\n\r\n")
		if got, _ := io.ReadAll(c); !strings.Contains(string(got), "502") {
			t.Errorf("the HTTP proxy says %q", got)
		}
		c.Close()
	}
	b.open("ssh")
	b.until(t, "connected", 20*time.Second, func() bool { return b.lines("msg=connected ") == 1 })
	text := b.log.String()
	if strings.Count(text, "is not reached") != 1 || !strings.Contains(text, `is not reached" names=0 destinations=4 ports="443 (12), 5222 (4)" within=10s`) {
		t.Errorf("the log has no such line, or more than one:\n%s", text)
	}
	if strings.Contains(text, "connect failed") || strings.Contains(text, "could not be made") {
		t.Errorf("the log has lines of each:\n%s", text)
	}
}

// Where one way was answered in a round, though it did not connect, nobody inside is asked,
// and nothing is said of the network.
func TestARoundInWhichOneWasAnsweredIsNotSilent(t *testing.T) {
	was := nothingMost
	t.Cleanup(func() { setKnobs(func() { nothingMost = was }) })
	setKnobs(func() { nothingMost = 500 * time.Millisecond })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := newSilentBench(t, ctx)
	shut, _ := gateWay(t, "")
	b.p.Chains[b.sshAt] = through(t, b.p.Chains[b.sshAt], shut)
	b.begins(t)
	b.until(t, "three rounds", 15*time.Second, func() bool {
		if s := b.e.Status().Silent; s != "" {
			t.Fatalf("the status says %q", s)
		}
		return b.lines(`msg="trying again"`) >= 3
	})
	if n := b.asked.Load(); n != 0 {
		t.Errorf("the resolvers inside were asked %d times", n)
	}
	if w := b.e.tally("mobile 432-35", b.p.Chains[b.tlsAt], time.Now()).weight(); w == 0 {
		t.Error("a way that nobody answered where others were does not count as one that failed")
	}
}

// The device comes to be on another network in the middle of a round in which no way
// connected: the round is left, and the next begins at once. What the system says besides is
// no reason to.
func TestTheRoundIsLeftForAnotherNetwork(t *testing.T) {
	was := nothingMost
	t.Cleanup(func() { setKnobs(func() { nothingMost = was }) })
	setKnobs(func() { nothingMost = 30 * time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := newSilentBench(t, ctx)
	b.begins(t)
	b.until(t, "each way is tried", 10*time.Second, func() bool { return b.lines(`msg="trying a chain"`) == 3 })
	for range 3 {
		b.e.Check()
		time.Sleep(50 * time.Millisecond)
	}
	six := lookOf("mobile 432-35", "192.0.2.10", "2001:db8:1::/64") // the same, with IPv6 since
	b.on.Store(&six)
	b.e.Check()
	time.Sleep(lookAgain + 100*time.Millisecond)
	if n := b.lines(`msg="trying a chain"`); n != 3 {
		t.Fatalf("%d were tried, the network being the same\n%s", n, b.log)
	}
	b.open("tls")
	home := lookOf("", "192.0.2.200", "")
	b.on.Store(&home)
	b.e.Check()
	took := b.until(t, "the next round", 5*time.Second, func() bool { return b.lines(`msg="trying a chain"`) > 3 })
	up := b.until(t, "connected", 5*time.Second, func() bool { return b.e.Status().State == StateConnected })
	t.Logf("the next round began after %v, and connected over %s after %v more", took.Round(time.Millisecond), b.e.Status().Chain, up.Round(time.Millisecond))
	if took > time.Second {
		t.Errorf("the next round began after %v", took)
	}
	if n := b.lines("the device is on another network, and no way connected yet"); n != 1 {
		t.Errorf("the log says %d times that a round is left\n%s", n, b.log)
	}
	if n := b.lines("the device is on another network, or on one again"); n != 1 {
		t.Errorf("%d lines for one change", n)
	}
}
