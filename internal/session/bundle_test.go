// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/short"
	"github.com/iprodev/novracore/internal/transport"
)

// fewLearned is what is known of a network that stops each connection after so many
// packets, the session going over short ones, or not yet.
func fewLearned(packets int, short bool) limits.Learned {
	return limits.Learned{Short: short, Known: 1, Stops: []limits.Stop{{At: time.Now(), Carried: limits.Carried{Packets: packets, Bytes: uint64(packets) * 650, Lived: time.Second}}}}
}

// shortNow is the way that tn's session goes on, and whether it is made of short connections.
func shortNow(tn *tunnel) (own *way, short bool) {
	tn.mu.Lock()
	defer tn.mu.Unlock()
	own = tn.lane0().own
	return own, own != nil && own.bundle != nil
}

// overOne waits until tn's session goes over one connection.
func overOne(t *testing.T, tn *tunnel) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if own, short := shortNow(tn); own != nil && !short {
			return
		}
		if time.Now().After(end) {
			t.Fatal("it goes over short connections still")
		}
	}
}

// Where the network stops each connection after so much, a session goes over many short
// ones, and nothing waits for one that was stopped: from the start, and where it turns to
// them on its way, and back.
func TestASessionOverShortConnections(t *testing.T) {
	for _, tc := range []struct {
		name string
		from bool // from the start
	}{{"from the start", true}, {"on its way", false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := startEchoServer(t, true)
			w := newChokingWay(t, srv.addr)
			if tc.from {
				w.after.Store(70 << 10)
			}
			lim := limits.New(fewLearned(131, tc.from), nil, nil)
			env := transport.Env{Trial: transport.NewGate(), Limits: func() *limits.Limits { return lim }}
			tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), env)
			stream, err := tn.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			asks := func(d time.Duration) (longest time.Duration) {
				for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
					longest = max(longest, askEcho(t, stream, 40<<10))
				}
				return longest
			}
			if !tc.from {
				asks(time.Second)
				if n := w.made.Load(); n != 1 {
					t.Fatalf("%d connections for a session over one", n)
				}
				if !lim.GoShort() {
					t.Fatal("it does not go over short ones")
				}
				time.Sleep(200 * time.Millisecond)
				w.after.Store(70 << 10)
			}
			if longest := asks(4 * time.Second); longest > 600*time.Millisecond {
				t.Errorf("an answer took %v", longest)
			}
			own, _ := shortNow(tn)
			if own == nil || own.bundle == nil {
				t.Fatal("the way is not made of short connections")
			}
			st := own.bundle.stats()
			t.Logf("%d connections, %+v", w.made.Load(), st)
			if st.Made < 20 || st.Stopped > 0 || st.Packets != 131 || st.Share < 30<<10 {
				t.Errorf("%+v", st)
			}
			if n := int(w.made.Load()); n > st.Made+short.Most+2 {
				t.Errorf("%d connections were made, and %d used", n, st.Made)
			}

			// The network stops them no more, and one is enough again.
			w.after.Store(0)
			lim.Opened(500)
			overOne(t, tn)
			before := w.made.Load()
			asks(3 * time.Second)
			if n := w.made.Load() - before; n > 1 {
				t.Errorf("%d connections more, with one enough", n)
			}
		})
	}
}

// Where the short ones are stopped as well the session goes over one connection again. The
// server hears that they are done with on none of them, and what is asked over the one is
// answered at once all the same.
func TestOneConnectionInThePlaceOfShortOnesThatWereStopped(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	lim := limits.New(fewLearned(131, true), nil, nil)
	env := transport.Env{Trial: transport.NewGate(), Limits: func() *limits.Limits { return lim }}
	tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), env)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	for range 10 {
		askEcho(t, stream, 40<<10)
		time.Sleep(20 * time.Millisecond)
	}
	if _, short := shortNow(tn); !short {
		t.Fatal("the way is not made of short connections")
	}
	w.stopAll()
	lim.NoShort()
	overOne(t, tn)
	if took := askEcho(t, stream, 40<<10); took > time.Second {
		t.Errorf("the first answer over one connection took %v", took)
	} else {
		t.Logf("the first answer over one connection took %v", took)
	}
}

// A share is what the parts leave, and where that is little some of the packets they leave to
// spare are used too: a way through a CDN whose connections take 19 to be made, in two pieces,
// goes on so where the network stops each after 40. Where short ones are stopped too, all that
// is to spare is needed.
func TestTheShareOfAShortConnection(t *testing.T) {
	learned := func(packets int, too bool) *limits.Limits {
		l := limits.New(fewLearned(packets+10, true), nil, nil)
		if !too {
			l = limits.New(fewLearned(packets, true), nil, nil)
		}
		for range 4 {
			if too {
				l.ShortOver(packets, true)
			}
		}
		return l
	}
	for _, tc := range []struct {
		packets, setup int
		part           float64
		too            bool // short ones are stopped as well
		share          int  // 0: not worth it
	}{
		{131, 17, 0, false, 70 * short.Packet},
		{50, 19, 0, false, 14 * short.Packet},
		{45, 19, 0, false, shortGood},
		{45, 19, 0, true, 11 * short.Packet},
		{40, 19, 0, false, 11 * short.Packet},
		{40, 19, 0, true, short.Least}, // it fits
		{35, 19, 0, false, short.Least},
		{29, 19, 0, true, short.Least},
		{28, 19, 0, true, 0},
		{24, 7, 0, false, 11 * short.Packet},
		{131, 20, xhttpPart, false, 45 * short.Packet},
		{53, 21, xhttpPart, false, 8 * short.Packet},
		{53, 21, xhttpPart, true, short.Least},
	} {
		l := learned(tc.packets, tc.too)
		if few, _ := l.Short(); few != tc.packets {
			t.Fatalf("stopped after %d packets, not %d", few, tc.packets)
		}
		tn := &tunnel{part: tc.part, limits: func() *limits.Limits { return l }}
		// What one took is taken for one or a few packets more than it takes at the least.
		setup := tc.setup
		for setup-min(setup/setupPart, setupMore) < tc.setup {
			setup++
		}
		tn.nextTakes.Store(int64(setup))
		if got := tn.ShortShare(tc.packets); got != tc.share {
			t.Errorf("%+v: a share of %d", tc, got)
		}
		for range setupsMany {
			l.Made(tc.setup, tc.setup)
		}
		b := &bundle{t: tn, lim: l}
		if got := b.worthLocked(tc.packets); got != (tc.share > 0) {
			t.Errorf("%+v: worth it: %v", tc, got)
		}
	}
}

// placed is a connection from one address to another.
type placed struct {
	net.Conn
	from, to string
}

func (p placed) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(p.from)) }
func (p placed) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(p.to)) }

// A port the device had for another of them in the last minutes, to the same address, is
// known: what is stopped over it says nothing of the network.
func TestAPortThatWasUsedBefore(t *testing.T) {
	b, now := &bundle{}, time.Now()
	for i, tc := range []struct {
		from, to string
		after    time.Duration
		used     bool
	}{
		{"192.0.2.7:40000", "203.0.113.5:443", 0, false},
		{"192.0.2.7:40002", "203.0.113.5:443", time.Second, false},
		{"192.0.2.7:40000", "203.0.113.5:443", 2 * time.Second, true},
		{"192.0.2.7:40000", "203.0.113.6:443", 3 * time.Second, false},
		{"192.0.2.7:40002", "203.0.113.5:443", portsFor + time.Second, true},
		{"192.0.2.7:40004", "203.0.113.5:443", 2*portsFor + 2*time.Second, false},
		{"192.0.2.7:40002", "203.0.113.5:443", 2*portsFor + 3*time.Second, true},
		{"192.0.2.7:40004", "203.0.113.5:443", 5 * portsFor, true}, // of the last there were
		{"192.0.2.7:40002", "203.0.113.5:443", 6 * portsFor, false},
	} {
		if got := b.usedLocked(&leg{raw: placed{from: tc.from, to: tc.to}}, now.Add(tc.after)); got != tc.used {
			t.Errorf("%d: from %s to %s after %v: used before: %v", i, tc.from, tc.to, tc.after, got)
		}
	}
	if b.usedLocked(&leg{}, now) {
		t.Error("used before, where it is not known")
	}
}

// One in five of the connections hangs as it is made, as over a port of one that the network
// stopped: the others do not wait for those, nor does what is asked.
func TestTheOthersDoNotWaitForOneThatHangs(t *testing.T) {
	t.Parallel()
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	w.after.Store(70 << 10)
	lim := limits.New(fewLearned(131, true), nil, nil)
	env := transport.Env{Trial: transport.NewGate(), Limits: func() *limits.Limits { return lim }}
	tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), env)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	w.mute.Store(5)
	var longest time.Duration
	asked := 0
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		longest = max(longest, askEcho(t, stream, 40<<10))
		asked++
	}
	tn.mu.Lock()
	own := tn.lane0().own
	tn.mu.Unlock()
	st := own.bundle.stats()
	t.Logf("%d asked, the slowest answered after %v; %d connections, %+v", asked, longest.Round(time.Millisecond), w.made.Load(), st)
	if longest > 1500*time.Millisecond {
		t.Errorf("an answer took %v", longest)
	}
	if st.Stopped > 0 {
		t.Errorf("%d are taken for stopped by the network", st.Stopped)
	}
}
