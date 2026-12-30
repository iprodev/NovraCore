// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/limits"
	nsession "github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/wire"
)

// fewOf is after how few packets a connection of c's kind is known to be stopped, and
// whether the session goes over short ones where it is on c.
func (b *kindsBench) fewOf(at int) (few int, short bool) {
	_, short = b.e.overShort("test", b.p.Chains[at])
	return b.e.stoppedAfter("test", b.p.Chains[at]).Few(), short
}

// slowest asks every 200 ms for d, and returns how long the slowest answer took.
func (b *kindsBench) slowest(d time.Duration) (longest time.Duration, answered, asked int) {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		began := time.Now()
		if asked++; b.ask() {
			answered++
		}
		longest = max(longest, time.Since(began))
	}
	return longest, answered, asked
}

// shortKnobs has what is done every few minutes, or within some seconds, done sooner.
func shortKnobs(t *testing.T, whole time.Duration) {
	t.Helper()
	if !packetsCounted {
		t.Skip("how many packets there are does not come out as on a network")
	}
	was, within, first, look := wholeEvery, carriesWithin, bestFirst, bestLook
	t.Cleanup(func() { setKnobs(func() { wholeEvery, carriesWithin, bestFirst, bestLook = was, within, first, look }) })
	setKnobs(func() { wholeEvery, carriesWithin, bestFirst, bestLook = whole, 4*time.Second, time.Hour, time.Hour })
}

// on is which of the profile's ways the session is on; -1, none. XHTTP's does not say to
// which address it goes: it is told by its stages.
func (b *kindsBench) on() int {
	ch, over := b.e.out.active(), b.e.Status().Chain
	if ch == nil {
		return -1
	}
	own, _ := ownOf(ch)
	return slices.IndexFunc(b.p.Chains, func(c config.Chain) bool {
		return c.Stages() == over && (!own.Addr.IsValid() || c.Server() == own.Addr.String())
	})
}

// Every connection of every way is stopped after 90 KB: more than a way is filled with, so
// that one is taken. Once it is stopped the session goes over short ones, and nothing waits
// for any that is; the others are found to be stopped as soon, and it stays. And once the
// network stops them no more, one whole connection shows it, and is enough again.
func TestASessionGoesOverShortConnections(t *testing.T) {
	shortKnobs(t, 3*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	ways := []*lineWay{b.tls, b.x, b.ssh}
	for _, w := range ways {
		w.most.Store(90 << 10)
	}
	b.again(t)
	if st := b.e.Status(); st.Chain != b.tlsStages {
		t.Fatalf("connected over %s, not TLS first", st.Chain)
	}
	b.fetch(t, 100<<10)
	waitFor(t, 10*time.Second, "the session goes over short connections", func() bool { _, short := b.fewOf(b.tlsAt); return short })
	time.Sleep(time.Second)
	longest, answered, asked := b.slowest(8 * time.Second)
	t.Logf("%d of %d asked were answered, the slowest after %v; %d, %d and %d connections", answered, asked, longest, b.tls.made.Load(), b.x.made.Load(), b.ssh.made.Load())
	if answered < asked || longest > 700*time.Millisecond {
		t.Errorf("%d of %d asked were answered, the slowest after %v", answered, asked, longest)
	}
	if st := b.e.Status(); st.Chain != b.tlsStages || st.Steadiness == SteadyNot {
		t.Errorf("on %s, %q", st.Chain, st.Steadiness)
	}
	if few, _ := b.fewOf(b.sshAt); few == 0 {
		t.Error("that SSH's are stopped as soon is not known")
	}

	for _, w := range ways {
		w.most.Store(0)
	}
	// On the same way, or on the first of the others that was looked at.
	waitFor(t, 25*time.Second, "one connection is enough again", func() bool {
		few, short := b.fewOf(slices.IndexFunc(b.p.Chains, func(c config.Chain) bool { return c.Stages() == b.e.Status().Chain }))
		return !short && few == 0
	})
	time.Sleep(time.Second)
	before := b.made()
	b.fetch(t, 300<<10)
	time.Sleep(time.Second)
	if n := b.made() - before; n > 3 {
		t.Errorf("%d connections more, with one enough", n)
	}
}

// Where another way carries on it takes the session, and the one before rests: nothing is
// left on the many short connections meanwhile.
func TestAWayThatCarriesOnTakesTheSession(t *testing.T) {
	shortKnobs(t, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	b.tls.most.Store(90 << 10)
	b.x.most.Store(90 << 10)
	b.again(t)
	b.fetch(t, 100<<10)
	sshStages := b.p.Chains[b.sshAt].Stages()
	b.askBeside(20 * time.Second)
	began := time.Now()
	waitFor(t, 30*time.Second, "the session is on SSH", func() bool { return b.e.Status().Chain == sshStages })
	t.Logf("on SSH after %v", time.Since(began).Round(100*time.Millisecond))
	waitFor(t, 5*time.Second, "TLS, whose connections are stopped, rests", func() bool {
		return b.e.steady.kindRests("test", b.p.Chains[b.tlsAt], time.Now())
	})
	if _, answered, asked := b.slowest(3 * time.Second); answered < asked {
		t.Errorf("%d of %d asked were answered", answered, asked)
	}
}

// A network may stop the connections to one address of the server's and not those to another:
// the same kind of way to that one is given a whole connection beside the short ones, though
// its kind is known to be stopped, and has the session, over the one, once it stood for a while.
func TestAnotherAddressOfAKindThatIsStopped(t *testing.T) {
	shortKnobs(t, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	for _, w := range []*lineWay{b.tls, b.x, b.ssh} {
		w.most.Store(90 << 10)
	}
	open := newLineWayAt(t, "127.0.0.2:0", b.tls.target, 0)
	b.p.Chains = append(slices.Clone(b.p.Chains), through(t, b.p.Chains[b.tlsAt], open.addr()))
	b.p.ID = "another" // nothing is remembered of it
	at := len(b.p.Chains) - 1
	b.e.raceAfter = 300 * time.Millisecond
	b.connect(t)
	began := time.Now()
	b.askBeside(45 * time.Second)
	waitFor(t, 40*time.Second, "the session is on the way to the other address", func() bool { return b.on() == at })
	if took := time.Since(began); took < lastsFor {
		t.Errorf("on it after %v, though others of its kind were stopped within seconds", took)
	}
	t.Logf("on it after %v", time.Since(began).Round(100*time.Millisecond))
	time.Sleep(3 * time.Second)
	if few, short := b.fewOf(at); b.on() != at || short {
		t.Errorf("on way %d, over short connections %v, one stopped after %d packets", b.on(), short, few)
	}
	before := open.made.Load()
	if _, answered, asked := b.slowest(3 * time.Second); answered < asked {
		t.Errorf("%d of %d asked were answered", answered, asked)
	}
	if n := open.made.Load() - before; n > 2 {
		t.Errorf("%d connections more, with one enough", n)
	}
}

// A way whose connections the network stops, and whose short ones are of no use, is left at
// once for one of which that is not known. Where it is known of all of them the session stays
// where it is, and that is said: it does not go round from one to the next.
func TestTheSessionDoesNotGoRoundWaysOfNoUse(t *testing.T) {
	shortKnobs(t, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	ofNoUse := func(at int) {
		lim := b.e.limitsOf("test", b.p.Chains[at])
		lim.Stopped(time.Now().Add(-time.Second), 0, limits.Carried{Packets: 50, Bytes: 30 << 10, Lived: time.Second})
		if lim.NoShort(); !lim.Useless() {
			t.Fatalf("way %d is of use yet", at)
		}
	}
	for at := range b.p.Chains {
		if at != b.sshAt {
			ofNoUse(at)
		}
	}
	b.askBeside(20 * time.Second)
	waitFor(t, 10*time.Second, "the session is on the one way that may be of use", func() bool { return b.on() == b.sshAt })
	ofNoUse(b.sshAt)
	waitFor(t, 5*time.Second, "it is said that no way holds", func() bool { return b.e.Status().Steadiness == SteadyNot })
	before := b.made()
	time.Sleep(5 * time.Second)
	// One may be made to be ready beside it.
	if n := b.made() - before; n > 2 || b.on() != b.sshAt {
		t.Errorf("%d connections more, and the session is on way %d", n, b.on())
	}
}

// Every way stopped after its first 20 KB, before it can be taken: the engine connects over
// short connections from the start. And the next time, too, with nothing found out anew.
func TestShortConnectionsFromTheStart(t *testing.T) {
	shortKnobs(t, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	for _, w := range []*lineWay{b.tls, b.x, b.ssh} {
		w.most.Store(60 << 10)
	}
	b.again(t)
	for range 2 {
		at := -1
		for i, c := range b.p.Chains {
			if c.Stages() == b.e.Status().Chain {
				at = i
			}
		}
		if few, short := b.fewOf(at); !short {
			t.Fatalf("connected over %s, and not over short connections; one is stopped after %d packets", b.e.Status().Chain, few)
		}
		if longest, answered, asked := b.slowest(5 * time.Second); answered < asked || longest > 700*time.Millisecond {
			t.Errorf("%d of %d asked were answered, the slowest after %v", answered, asked, longest)
		}
		if err := b.e.Disconnect(ctx); err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		b.connect(t)
		if took := time.Since(began); took > time.Second {
			t.Errorf("connected again after %v", took.Round(10*time.Millisecond))
		}
	}
}

// A network lets connections carry megabytes, and then begins to stop each after its first 60 KB:
// how far those before were let go says nothing of it any more, and the session goes over short
// ones as soon as it is seen that one after another is stopped, not an hour later; also where
// there is no other way.
func TestANetworkThatBeginsToStopEach(t *testing.T) {
	for _, alone := range []bool{true, false} {
		t.Run(fmt.Sprintf("alone %v", alone), func(t *testing.T) {
			shortKnobs(t, time.Hour)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			b := newKindsBench(t, ctx, 0, false)
			if alone {
				if err := b.e.Disconnect(ctx); err != nil {
					t.Fatal(err)
				}
				b.p.ID, b.p.Chains = "another", b.p.Chains[b.tlsAt:b.tlsAt+1]
				b.connect(t)
			}
			source := serveTCP(t, func(c net.Conn) { c.Write(make([]byte, 200<<10)) })
			for range 8 {
				if _, ok := b.page(source, 5*time.Second); !ok {
					t.Fatal("a page did not come, though nothing is stopped")
				}
				time.Sleep(400 * time.Millisecond)
			}
			for _, w := range []*lineWay{b.tls, b.x, b.ssh} {
				w.most.Store(60 << 10)
			}
			began := time.Now()
			for soon := 0; soon < 5; {
				took, ok := b.page(source, 10*time.Second)
				t.Logf("after %v: a page in %v, whole: %v", time.Since(began).Round(100*time.Millisecond), took.Round(10*time.Millisecond), ok)
				if soon++; !ok || took > time.Second {
					soon = 0
				}
				if time.Since(began) > 45*time.Second {
					t.Fatal("pages do not come")
				}
				time.Sleep(400 * time.Millisecond)
			}
			at := -1 // it may just be going to another
			waitFor(t, 5*time.Second, "the session is on one of the ways", func() bool { at = b.on(); return at >= 0 })
			if few, short := b.fewOf(at); !short {
				t.Errorf("on way %d, over short connections: %v; one is stopped after %d packets", at, short, few)
			}
		})
	}
}

// page fetches what source gives, and returns how long that took, and whether all came.
func (b *kindsBench) page(source string, within time.Duration) (took time.Duration, ok bool) {
	began := time.Now()
	conn, err := net.DialTimeout("tcp", *b.socks.Load(), time.Second)
	if err != nil {
		return time.Since(began), false
	}
	defer conn.Close()
	conn.SetDeadline(began.Add(within))
	dst, _ := transport.ParseAddress(source)
	if socks5.Connect(conn, dst) != nil {
		return time.Since(began), false
	}
	_, err = io.Copy(io.Discard, conn)
	return time.Since(began), err == nil
}

// Each way that comes up is stopped after its first 60 KB, and one more hangs, which comes to
// nothing after a minute: that is not waited for. Another is looked for for a while, and
// then the session begins over short connections. The next time what hung is tried before
// them again, being known for nothing else, but they do not wait for it long.
func TestAWayThatHangsIsNotWaitedFor(t *testing.T) {
	shortKnobs(t, time.Hour)
	was := lookFirst
	t.Cleanup(func() { setKnobs(func() { lookFirst = was }) })
	setKnobs(func() { lookFirst = 2 * time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	for _, w := range []*lineWay{b.tls, b.x, b.ssh} {
		w.most.Store(60 << 10)
	}
	mute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	b.p.ID = "another" // nothing is remembered of it
	b.p.Chains = append(slices.Clone(b.p.Chains), through(t, b.p.Chains[b.tlsAt], mute.Addr().String()))
	// Longer than it takes to see that what was stopped is so still: the one that is made
	// again first is to have the session.
	b.e.raceAfter = 1500 * time.Millisecond
	for n, most := range []time.Duration{10 * time.Second, 4 * time.Second} {
		began := time.Now()
		b.connect(t)
		took := time.Since(began).Round(10 * time.Millisecond)
		at := slices.IndexFunc(b.p.Chains, func(c config.Chain) bool { return c.Stages() == b.e.Status().Chain })
		_, short := b.fewOf(at)
		t.Logf("connected over %s after %v, over short connections: %v", b.e.Status().Chain, took, short)
		if took > most || !short {
			t.Errorf("time %d: connected after %v, over short connections: %v", n+1, took, short)
		}
		if longest, answered, asked := b.slowest(3 * time.Second); answered < asked || longest > 700*time.Millisecond {
			t.Errorf("%d of %d asked were answered, the slowest after %v", answered, asked, longest)
		}
		if err := b.e.Disconnect(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// One way comes up, to be stopped after its first 60 KB, and all that is left hangs, which comes
// to nothing after a minute. That says too little of the network for short connections beside
// them; but they are not waited for either, once nothing was done in any for as long as another
// way is looked for: the one that came up is taken.
func TestTheLastThatHangAreNotWaitedFor(t *testing.T) {
	shortKnobs(t, time.Hour)
	was := lookFirst
	t.Cleanup(func() { setKnobs(func() { lookFirst = was }) })
	setKnobs(func() { lookFirst = 2 * time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	b.tls.most.Store(60 << 10)
	mute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	tls := b.p.Chains[b.tlsAt]
	b.p.ID = "another" // nothing is remembered of it
	b.p.Chains = []config.Chain{through(t, b.p.Chains[b.xAt], mute.Addr().String()), tls, through(t, b.p.Chains[b.sshAt], mute.Addr().String())}
	b.e.raceAfter = time.Second
	began := time.Now()
	b.connect(t)
	took := time.Since(began).Round(10 * time.Millisecond)
	t.Logf("connected over %s after %v", b.e.Status().Chain, took)
	if b.e.Status().Chain != b.tlsStages || took > 15*time.Second {
		t.Errorf("connected over %s after %v", b.e.Status().Chain, took)
	}
	if longest, answered, asked := b.slowest(3 * time.Second); answered < asked {
		t.Errorf("%d of %d asked were answered, the slowest after %v", answered, asked, longest)
	}
}

// Where the network stops each connection after so few packets that short ones are not worth
// it, none is taken for that: the others go on, and a way over DNS, tried last, has the
// session.
func TestWhereShortConnectionsAreNotWorthItTheOthersGoOn(t *testing.T) {
	shortKnobs(t, time.Hour)
	was, few := lookFirst, earlyFew
	t.Cleanup(func() { setKnobs(func() { lookFirst, earlyFew = was, few }) })
	// How many packets 16 KB are depends on how busy the machine is: they are few either way.
	setKnobs(func() { lookFirst, earlyFew = time.Second, 200 })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, true)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	for _, w := range []*lineWay{b.tls, b.x, b.ssh} {
		w.most.Store(16 << 10)
	}
	b.p.ID = "another" // nothing is remembered of it
	b.e.raceAfter = 1500 * time.Millisecond
	began := time.Now()
	b.connect(t)
	at := slices.IndexFunc(b.p.Chains, func(c config.Chain) bool { return c.Stages() == b.e.Status().Chain })
	t.Logf("connected over %s after %v", b.e.Status().Chain, time.Since(began).Round(100*time.Millisecond))
	if at != b.dnsAt {
		t.Fatalf("connected over %s, and not over DNS", b.e.Status().Chain)
	}
	if longest, answered, asked := b.slowest(5 * time.Second); answered < asked {
		t.Errorf("%d of %d asked were answered, the slowest after %v", answered, asked, longest)
	}
}

// The first way over short connections has to show that they carry before it is taken: where
// the network stops those as they are made, though it let so much more through of one before,
// the others go on, and a way over DNS, tried last, has the session.
func TestShortConnectionsThatBringTooLittleAreNotTaken(t *testing.T) {
	shortKnobs(t, time.Hour)
	was := lookFirst
	t.Cleanup(func() { setKnobs(func() { lookFirst = was }) })
	setKnobs(func() { lookFirst = time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, true)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	all := []*lineWay{b.tls, b.x, b.ssh}
	for _, w := range all {
		w.most.Store(60 << 10)
	}
	b.p.ID = "another" // nothing is remembered of it
	// DNS answers only once short ones had their turn.
	answers := b.gateDNS(t)
	b.e.raceAfter = 1500 * time.Millisecond
	tried := make(chan bool, 1)
	go func() {
		for ; ctx.Err() == nil; time.Sleep(time.Millisecond) {
			for _, at := range []int{b.tlsAt, b.xAt, b.sshAt} {
				if _, short := b.fewOf(at); short {
					for _, w := range all {
						w.most.Store(8 << 10)
					}
					tried <- true
					time.Sleep(1500 * time.Millisecond)
					answers.Store(true)
					return
				}
			}
		}
	}()
	began := time.Now()
	b.connect(t)
	at := slices.IndexFunc(b.p.Chains, func(c config.Chain) bool { return c.Stages() == b.e.Status().Chain })
	t.Logf("connected over %s after %v", b.e.Status().Chain, time.Since(began).Round(100*time.Millisecond))
	select {
	case <-tried:
	default:
		t.Fatal("no way was tried over short connections")
	}
	if at != b.dnsAt {
		t.Fatalf("connected over %s, and not over DNS", b.e.Status().Chain)
	}
	if longest, answered, asked := b.slowest(5 * time.Second); answered < asked {
		t.Errorf("%d of %d asked were answered, the slowest after %v", answered, asked, longest)
	}
}

// The first way over short connections is taken where what it was filled with came in time,
// over one connection too, nothing being left for each of the short ones; and, whatever it
// brought, where nothing else connected.
func TestWhichWayOverShortConnectionsIsTaken(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	c, ch := b.p.Chains[b.tlsAt], b.e.out.active()
	if !takesShorts(ch) {
		t.Fatal("the server takes no short connections")
	}
	all, some := proof{asked: true, health: healthy, came: transport.ShortProofSize}, proof{asked: true, came: 4 << 10}
	one := proof{asked: true, health: healthy, came: transport.ProofSize}
	for n, tc := range []struct {
		name             string
		did              proof
		none, any        bool // there are to be no short ones by then; nothing else connected
		takes, new, left bool // what comes of it: taken, still to be seen, short ones left for a while
	}{
		{"all came", all, false, false, true, false, false},
		{"all came, over one", one, true, false, true, false, true},
		{"all came, and there are to be no more", all, true, false, false, false, true},
		{"some came", some, false, false, false, false, true},
		{"none known of", proof{}, true, false, false, false, true},
		{"some came, and nothing else connected", some, false, true, true, true, false},
	} {
		network := fmt.Sprint("network ", n)
		lim := b.e.stoppedAfter(network, c)
		lim.Stopped(time.Now().Add(-time.Second), 0, limits.Carried{Packets: 50, Bytes: 30 << 10, Lived: time.Second})
		if !lim.GoShort() || !b.e.freshShort(network, c) {
			t.Fatalf("%s: the session is not to go over short connections", tc.name)
		}
		if tc.none {
			lim.NoShort()
		}
		if got := b.e.shortsDo(network, c, ch, tc.did, tc.any); got != tc.takes || lim.ShortNew() != tc.new || lim.NoShorts() != tc.left {
			t.Errorf("%s: taken %v, still to be seen %v, left for a while %v", tc.name, got, lim.ShortNew(), lim.NoShorts())
		}
	}
}

// Where nothing else connects a way is taken all the same, though short connections, by which
// it was tried first, bring as little as one does.
func TestAWayIsTakenWhereNothingElseConnects(t *testing.T) {
	shortKnobs(t, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	c := b.p.Chains[b.tlsAt]
	b.p.Chains = []config.Chain{c}
	b.p.ID = "another" // nothing is remembered of it, but that its connections are stopped
	b.e.stoppedAfter("test", c).Stopped(time.Now().Add(-time.Second), 0, limits.Carried{Packets: 50, Bytes: 30 << 10, Lived: time.Second})
	b.tls.most.Store(10 << 10)
	began := time.Now()
	b.connect(t)
	t.Logf("connected after %v", time.Since(began).Round(100*time.Millisecond))
}

// gateDNS puts a relay before the resolver of the way over DNS, which lets nothing through
// until what it returns is true.
func (b *kindsBench) gateDNS(t *testing.T) *atomic.Bool {
	t.Helper()
	resolver := b.settings.DNSTunnel.Resolvers[0]
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	open := &atomic.Bool{}
	go func() {
		to := map[string]net.Conn{}
		buf := make([]byte, 64<<10)
		for {
			n, from, err := ln.ReadFrom(buf)
			if err != nil {
				for _, c := range to {
					c.Close()
				}
				return
			}
			c := to[from.String()]
			if c == nil {
				if c, err = net.Dial("udp", resolver); err != nil {
					continue
				}
				to[from.String()] = c
				go func() {
					buf := make([]byte, 64<<10)
					for {
						n, err := c.Read(buf)
						if err != nil {
							return
						}
						if open.Load() {
							ln.WriteTo(buf[:n], from)
						}
					}
				}()
			}
			if open.Load() {
				c.Write(buf[:n])
			}
		}
	}()
	raw, err := json.Marshal(b.p.Chains[b.dnsAt])
	if err != nil {
		t.Fatal(err)
	}
	var c config.Chain
	if err := json.Unmarshal(bytes.ReplaceAll(raw, []byte(resolver), []byte(ln.LocalAddr().String())), &c); err != nil {
		t.Fatal(err)
	}
	b.p.Chains = slices.Clone(b.p.Chains)
	b.p.Chains[b.dnsAt] = c
	b.settings.DNSTunnel.Resolvers = []string{ln.LocalAddr().String()}
	return open
}

// While the session goes over short connections the others are begun beside it one after
// another, a head start apart: two that hang do not keep one that carries on from it.
func TestOnesThatHangKeepNoneFromTheSession(t *testing.T) {
	shortKnobs(t, time.Hour)
	was := lookFirst
	t.Cleanup(func() { setKnobs(func() { lookFirst = was }) })
	setKnobs(func() { lookFirst = 2 * time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	for _, w := range []*lineWay{b.tls, b.ssh} {
		w.most.Store(60 << 10)
	}
	b.x.off.Store(true)
	b.p.ID = "another" // nothing is remembered of it
	x := b.p.Chains[b.xAt]
	for _, at := range []string{"127.0.0.2:0", "127.0.0.3:0"} { // before the one at 127.0.0.1
		mute, err := net.Listen("tcp", at)
		if err != nil {
			t.Fatal(err)
		}
		defer mute.Close()
		b.p.Chains = append(slices.Clone(b.p.Chains), through(t, x, mute.Addr().String()))
	}
	b.e.raceAfter = 300 * time.Millisecond
	b.connect(t)
	b.x.off.Store(false)
	at := slices.IndexFunc(b.p.Chains, func(c config.Chain) bool { return c.Stages() == b.e.Status().Chain })
	if _, short := b.fewOf(at); !short {
		t.Fatalf("connected over %s, and not over short connections: %+v", b.e.Status().Chain, b.e.stoppedAfter("test", b.p.Chains[at]).Learned())
	}
	b.askBeside(15 * time.Second)
	made, began := b.x.made.Load(), time.Now()
	waitFor(t, 10*time.Second, "the session is on XHTTP", func() bool { return b.e.Status().Chain == b.xS && b.x.made.Load() > made })
	t.Logf("on XHTTP after %v", time.Since(began).Round(100*time.Millisecond))
}

// One that failed beside the short connections is tried again now and then: once it comes up
// it takes the session.
func TestAWayThatComesUpLaterTakesTheSession(t *testing.T) {
	shortKnobs(t, time.Hour)
	was, rest := lookFirst, extraRest
	t.Cleanup(func() { setKnobs(func() { lookFirst, extraRest = was, rest }) })
	setKnobs(func() { lookFirst, extraRest = 2*time.Second, time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	for _, w := range []*lineWay{b.tls, b.ssh} {
		w.most.Store(60 << 10)
	}
	b.p.ID = "another" // nothing is remembered of it
	shut := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	b.p.Chains[b.xAt] = through(t, b.p.Chains[b.xAt], shut)
	b.e.raceAfter = 300 * time.Millisecond
	b.connect(t)
	b.askBeside(20 * time.Second)
	time.Sleep(4 * time.Second)
	if at := b.e.Status().Chain; at == b.xS {
		t.Fatalf("on %s, which nothing answers", at)
	}
	newLineWayAt(t, shut, b.x.target, 0)
	began := time.Now()
	waitFor(t, 12*time.Second, "the session is on XHTTP", func() bool { return b.e.Status().Chain == b.xS })
	t.Logf("on XHTTP after %v", time.Since(began).Round(100*time.Millisecond))
}

// A kind whose connections were stopped too is looked at again now and then: once the
// network stops those no more the session goes to it, though it does those of the kind in
// use still.
func TestAKindThatIsStoppedNoMoreTakesTheSession(t *testing.T) {
	shortKnobs(t, 3*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	for _, w := range []*lineWay{b.tls, b.x, b.ssh} {
		w.most.Store(90 << 10)
	}
	b.again(t)
	b.fetch(t, 100<<10)
	waitFor(t, 20*time.Second, "SSH's are known to be stopped", func() bool { few, _ := b.fewOf(b.sshAt); return few > 0 })
	if st := b.e.Status(); st.Chain != b.tlsStages {
		t.Fatalf("on %s, not TLS", st.Chain)
	}
	b.ssh.most.Store(0)
	b.askBeside(45 * time.Second)
	began, sshStages := time.Now(), b.p.Chains[b.sshAt].Stages()
	waitFor(t, 40*time.Second, "the session is on SSH", func() bool { return b.e.Status().Chain == sshStages })
	t.Logf("on SSH after %v", time.Since(began).Round(100*time.Millisecond))
	if few, _ := b.fewOf(b.tlsAt); few == 0 {
		t.Error("that TLS's are stopped still is not known any more")
	}
}

// Those that can go over short connections are tried after the others that worked on the
// network lately, and one that was not tried there, and before the rest of those and the
// ones that failed.
func TestWhenShortConnectionsHaveTheirTurn(t *testing.T) {
	now := time.Now()
	scrambled := steadyChain(t, "scrambled", "192.0.2.1:8443", nil)
	chains := []config.Chain{scrambled}
	for i := range 6 {
		chains = append(chains, steadyChain(t, "quic", fmt.Sprintf("192.0.2.1:%d", 443+i), nil))
	}
	e := New(Config{Logger: slog.New(slog.DiscardHandler)})
	tries := []int{0, 1, 2, 3, 4, 5, 6}
	is := func(want ...int) {
		t.Helper()
		if got := e.shortLast("net", chains, tries, now); !slices.Equal(got, want) {
			t.Errorf("in the order %v, not %v", got, want)
		}
	}
	is(0, 1, 2, 3, 4, 5, 6)
	e.note("net", chains[2], failedOnce, now)
	is(0, 1, 2, 3, 4, 5, 6)
	e.limitStopped("net", scrambled, transport.WayNews{Made: now.Add(-2 * time.Second), Lived: time.Second, Received: 30 << 10, Count: wire.Count{Passed: 50}})
	if few := e.stoppedAfter("net", scrambled).Few(); few != 50 {
		t.Fatalf("known to be stopped after %d packets, not 50", few)
	}
	is(1, 0, 3, 4, 5, 6, 2)
	e.note("net", chains[5], connectedOnce, now)
	is(1, 5, 0, 3, 4, 6, 2)
	for _, c := range append(chains[1:], chains[5]) {
		e.note("net", c, failedOnce, now)
	}
	is(0, 1, 2, 3, 4, 5, 6)
	e.ApplyWays(config.WaysSettings{Learn: config.LearnOff})
	is(0, 1, 2, 3, 4, 5, 6)
}

// Of the forms of one kind that go over short connections the one that leaves each the most
// room goes first, by what making one was seen to take, of those that come up there; then the
// others, by what their form takes. Each kind keeps the places it had among the others, and
// the user's own order stands.
func TestTheFormThatLeavesTheMostRoomGoesFirst(t *testing.T) {
	const network = "mobile 432-35"
	const (
		whole = iota
		quic
		urgent
		split
		disorder
		records
	)
	all := cdnChains(t, nil)
	chains := []config.Chain{all[1], all[2], all[3], all[7], all[8], all[9]}
	m := &helloMemory{}
	e := &Engine{log: quietLog(), cfg: Config{Memory: m}}
	e.noteHellos("p", chains)
	now := time.Now()
	is := func(what string, want ...int) {
		t.Helper()
		want = slices.DeleteFunc(want, func(i int) bool { return !sendsForm(formOf(chains[i])) })
		if got := e.orderFresh(chains, "", network, now); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	made := now.Add(-time.Minute)
	stopped := func(i, after int) {
		t.Helper()
		made = made.Add(time.Second)
		e.limitStopped(network, chains[i], transport.WayNews{Made: made, Lived: time.Second, Received: 30 << 10, Count: wire.Count{Passed: after}})
	}
	e.helloStopped(network, chains[whole], "") // it is by the name, as far as is known
	is("as the forms are", whole, quic, urgent, split, disorder, records)
	stopped(whole, 60)
	is("one is stopped after few packets, and so may the others be", whole, quic, urgent, disorder, split, records)
	stopped(split, 60)
	is("another is too, which comes up there", whole, quic, split, urgent, disorder, records)
	e.shortable(network, chains[whole]).Made(24, 24)
	e.shortable(network, chains[split]).Made(12, 12)
	is("that takes fewer packets to be made", split, quic, whole, urgent, disorder, records)
	stopped(split, 45)
	is("and is let carry fewer", whole, quic, split, urgent, disorder, records)
	m.ordered = true
	e.noteHellos("p", chains)
	is("in the user's own order", whole, quic, urgent, split, disorder, records)
}

// Whether short connections may do well goes by what is left of each: where making one is
// known to take few packets, they may where the network stops one far sooner.
func TestWhereShortConnectionsMayDoWell(t *testing.T) {
	for _, tc := range []struct {
		packets, setup int
		may            bool
	}{{36, 0, true}, {35, 0, false}, {36, 21, true}, {36, 29, true}, {27, 11, true}, {26, 11, true}, {25, 11, false}, {20, 7, false}, {0, 11, false}} {
		if got := enough(tc.packets, tc.setup); got != tc.may {
			t.Errorf("stopped after %d packets, %d to make one: %v", tc.packets, tc.setup, got)
		}
	}
}

// With what is learned turned off nothing goes over short connections; nor does a way over
// SSH, whatever the last run had it do, nor one that begins in pieces, or with its name in
// pieces, REALITY's too, as making each would take most of what the network lets one carry.
func TestWhatNeverGoesShort(t *testing.T) {
	e := New(Config{})
	chain := func(kind, options string) config.Chain {
		return config.Chain{Exit: config.Stage{Type: "relay"}, Session: &config.Stage{Type: kind, Options: []byte(`{"server":"127.0.0.1:443","server_key":"a","user_key":"b",` + options + `}`)}, Carrier: config.Stage{Type: "direct"}}
	}
	const (
		// As links have them.
		wholeSays, piecesSays, sniSays = `"fragment":false`, `"fragment":true`, `"fragment":{"name_only":true,"size":1}`
	)
	for _, kind := range []string{"tls", "reality", "cdn", "xhttp"} {
		more := ""
		if kind == "cdn" {
			more = `,"host":"cdn.example.org"`
		}
		whole := chain(kind, wholeSays+more)
		for form, says := range map[string]string{config.FormPieces: piecesSays, config.FormSNI: sniSays} {
			c := chain(kind, says+more)
			if formOf(c) != form {
				t.Fatalf("%s: %s, not %s", kind, formOf(c), form)
			}
			if e.shortable("net", c) != nil {
				t.Errorf("%s: %s goes over short connections", kind, form)
			}
			if !e.learns(transport.Env{}, c).Whole {
				t.Errorf("%s: %s is made of short connections once another form of its kind is", kind, form)
			}
			if e.stoppedAfter("net", c) == e.stoppedAfter("net", whole) {
				t.Errorf("%s: what is known of %s is what is of another form", kind, form)
			}
		}
		for _, c := range []config.Chain{whole, chain(kind, `"hello":{"as":"split"}`+more)} {
			if e.shortable("net", c) == nil || e.learns(transport.Env{}, c).Whole {
				t.Errorf("%s: %s does not go over short connections", kind, formOf(c))
			}
		}
	}
	if c := chain("scrambled", `"user":"ops"`); e.shortable("net", c) == nil || e.learns(transport.Env{}, c).Whole { // it has no form to say
		t.Error("scrambled TCP does not go over short connections")
	}
	overSSH := chain("ssh", `"user":"ops"`)
	if e.shortable("net", overSSH) != nil || !e.learns(transport.Env{}, overSSH).Whole {
		t.Error("SSH goes over short connections")
	}
	if e.stoppedAfter("net", overSSH) == nil {
		t.Error("nothing is learned of how much a connection over SSH carries")
	}
	whole := chain("tls", wholeSays)
	e.ApplyWays(config.WaysSettings{Learn: config.LearnOff})
	if e.shortable("net", whole) != nil {
		t.Error("turned off, it goes over them all the same")
	}
}

// What core v0.99.0 kept of a way over SSH, that the session goes over short connections, and
// what one of before kept of all of them, has it go over none; what one connection carries is
// known on.
func TestSSHStaysWholeWhateverIsRemembered(t *testing.T) {
	now := time.Now()
	own, other := steadyChain(t, "ssh", "192.0.2.1:22", nil), steadyChain(t, "ssh", "192.0.2.2:22", nil)
	scrambled := steadyChain(t, "scrambled", "192.0.2.1:8443", nil)
	short := limits.Learned{Short: true, Known: 1, Alone: true, At: now, Stops: []limits.Stop{{At: now, Carried: limits.Carried{Packets: 130, Bytes: 80 << 10, Lived: time.Second}}}}
	m := &keptMemory{}
	keep := func(name string, all any) {
		raw, err := json.Marshal(map[string]any{"net": all})
		if err != nil {
			t.Fatal(err)
		}
		m.Keep(name, raw)
	}
	keep(connsName, map[string]limits.Learned{own.Digest(): short, scrambled.Digest(): short})
	keep(oldConns+"ssh", short)
	e := New(Config{Memory: m, Network: func() string { return "net" }})
	for _, c := range []config.Chain{own, other} {
		env := e.learns(transport.Env{}, c)
		_, known := env.Limits().Short()
		if _, on := e.overShort("net", c); on || known || !env.Whole || e.takenShort("net", c) || e.goesWell("net", c) {
			t.Errorf("to %s it goes over short connections", c.Server())
		}
		if few := e.stoppedAfter("net", c).Few(); few != 130 {
			t.Errorf("to %s one is known to be stopped after %d packets, not 130", c.Server(), few)
		}
	}
	if _, on := e.overShort("net", scrambled); !on {
		t.Error("scrambled TCP does not go on so")
	}
}

// What a server said of short connections is known in the next run, and changes with what it
// says then; one that never said is not known.
func TestWhichServersTakeShortConnections(t *testing.T) {
	m := &keptMemory{}
	known := func(peer string, takes, says bool) {
		t.Helper()
		if got, said := New(Config{Memory: m}).serverTakesShorts(peer); got != takes || said != says {
			t.Errorf("%s: takes them %v, said so %v; not %v, %v", peer, got, said, takes, says)
		}
	}
	e := New(Config{Memory: m})
	known("a", false, false)
	e.saidTakes("a", true)
	e.saidTakes("b", false)
	known("a", true, true)
	known("b", false, true)
	known("c", false, false)
	New(Config{Memory: m}).saidTakes("b", true)
	known("b", true, true)
	known("a", true, true)
	for i := range 2 * takenMost {
		e.saidTakes(fmt.Sprintf("another %d", i), true)
	}
	if n := len(e.takenShorts.servers); n > takenMost {
		t.Errorf("of %d servers is kept what they said", n)
	}
	known(fmt.Sprintf("another %d", 2*takenMost-1), true, true)
	m.Keep(takenName, json.RawMessage(`"no map"`))
	known("a", false, false)
}

// carriedLittle has what a version of before knew, one that had no short connections, of a
// network that stops each connection after 60 KB: a way over DNS carried there, and the others
// brought little; and nothing of whether the server takes short ones.
func (b *kindsBench) carriedLittle() {
	now := time.Now()
	b.e.noteCarried("test", b.p.Chains, b.p.Chains[b.dnsAt], true, now.Add(-time.Hour))
	for _, i := range []int{b.tlsAt, b.xAt, b.sshAt} {
		c := b.p.Chains[i]
		b.e.noteCarried("test", b.p.Chains, c, false, now.Add(-time.Hour))
		b.e.limitStopped("test", c, transport.WayNews{Made: now.Add(-2 * time.Second), Lived: time.Second, Received: 50 << 10, Count: wire.Count{Passed: 90}})
	}
	b.e.takenShorts.mu.Lock()
	b.e.takenShorts.servers = map[string]takesShort{}
	b.e.takenShorts.mu.Unlock()
}

// On a network that stops each connection after few packets, where a way over DNS carried and
// the others brought little, those are not left behind it for that: the session begins over
// short connections. Where the server takes none, which the first that comes up tells, it is
// on DNS, and the next time with none of the others made.
func TestWhatBroughtLittleGoesOverShortConnections(t *testing.T) {
	shortKnobs(t, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, takes := range []bool{true, false} {
		t.Run(fmt.Sprintf("the server takes them: %v", takes), func(t *testing.T) {
			nsession.ServerShorts = takes
			t.Cleanup(func() { nsession.ServerShorts = true })
			b := newKindsBench(t, ctx, 0, true)
			if err := b.e.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}
			for _, w := range []*lineWay{b.tls, b.x, b.ssh} {
				w.most.Store(60 << 10)
			}
			b.p.ID = "another" // nothing is remembered of it
			b.carriedLittle()
			for n := range 2 {
				made, began := b.made(), time.Now()
				b.connect(t)
				took, on := time.Since(began).Round(10*time.Millisecond), b.e.Status().Chain
				at := slices.IndexFunc(b.p.Chains, func(c config.Chain) bool { return c.Stages() == on })
				_, short := b.fewOf(at)
				t.Logf("connected over %s after %v, over short connections: %v; %d made of the others", on, took, short, b.made()-made)
				switch {
				case took > 2*time.Second:
					t.Errorf("time %d: connected after %v", n+1, took)
				case takes && !short:
					t.Errorf("time %d: on %s, and not over short connections", n+1, on)
				case !takes && at != b.dnsAt:
					t.Errorf("time %d: on %s, and not over DNS", n+1, on)
				case !takes && b.made()-made > int64(1-n):
					t.Errorf("time %d: %d connections were made for nothing", n+1, b.made()-made)
				}
				if longest, answered, asked := b.slowest(3 * time.Second); answered < asked {
					t.Errorf("%d of %d asked were answered, the slowest after %v", answered, asked, longest)
				}
				if err := b.e.Disconnect(ctx); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// Connected over DNS, as none of the others came up then: one of those known to be stopped
// after few packets takes the session as DNS is looked to be left, over short connections,
// though it brought little on the network before.
func TestDNSIsLeftForShortConnections(t *testing.T) {
	shortKnobs(t, time.Hour)
	was, most := bestOffDNS, bestDNSMax
	t.Cleanup(func() { setKnobs(func() { bestOffDNS, bestDNSMax = was, most }) })
	setKnobs(func() {
		bestFirst, bestLook, bestOffDNS, bestDNSMax = 3*time.Second, 200*time.Millisecond, 3*time.Second, 3*time.Second
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, true)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	ways := []*lineWay{b.tls, b.x, b.ssh}
	for _, w := range ways {
		w.most.Store(60 << 10)
		w.off.Store(true)
	}
	b.p.ID = "another" // nothing is remembered of it
	b.carriedLittle()
	b.e.raceAfter = 300 * time.Millisecond
	b.connect(t)
	if at := b.e.Status().Chain; at != b.p.Chains[b.dnsAt].Stages() {
		t.Fatalf("connected over %s, which nothing comes through", at)
	}
	for _, w := range ways {
		w.off.Store(false)
	}
	began := time.Now()
	waitFor(t, 30*time.Second, "the session is off DNS", func() bool { return b.e.Status().Chain != b.p.Chains[b.dnsAt].Stages() })
	on := b.e.Status().Chain
	t.Logf("on %s after %v", on, time.Since(began).Round(100*time.Millisecond))
	at := slices.IndexFunc(b.p.Chains, func(c config.Chain) bool { return c.Stages() == on })
	longest, answered, asked := b.slowest(5 * time.Second)
	if _, short := b.fewOf(at); !short || b.e.Status().Chain != on || answered < asked || longest > 700*time.Millisecond {
		t.Errorf("on %s and then %s, over short connections: %v; %d of %d asked were answered, the slowest after %v", on, b.e.Status().Chain, short, answered, asked, longest)
	}
}

// Of the ways that came up and were stopped one is made again over short connections, and
// where that hangs the next is begun beside it: the first that comes up has the session.
func TestOneThatHangsKeepsNoOtherFromItsTurn(t *testing.T) {
	shortKnobs(t, time.Hour)
	was := lookFirst
	t.Cleanup(func() { setKnobs(func() { lookFirst = was }) })
	setKnobs(func() { lookFirst = 2 * time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	for _, w := range []*lineWay{b.tls, b.x, b.ssh} {
		w.most.Store(60 << 10)
	}
	mute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	b.p.ID = "another" // nothing is remembered of it
	b.p.Chains = append(slices.Clone(b.p.Chains), through(t, b.p.Chains[b.tlsAt], mute.Addr().String()))
	b.e.raceAfter = 300 * time.Millisecond
	// Each came up; TLS, whose short connections would carry the most, does not when it is
	// made again. (SSH is not made so at all.)
	time.AfterFunc(1800*time.Millisecond, func() { b.tls.off.Store(true) })
	began := time.Now()
	b.connect(t)
	at, took := b.e.Status().Chain, time.Since(began).Round(10*time.Millisecond)
	_, short := b.fewOf(b.xAt)
	t.Logf("connected over %s after %v", at, took)
	if at != b.xS || !short || took > 10*time.Second {
		t.Errorf("connected over %s after %v, over short connections: %v", at, took, short)
	}
	if _, short := b.fewOf(b.sshAt); short {
		t.Error("SSH goes over short connections")
	}
	if longest, answered, asked := b.slowest(3 * time.Second); answered < asked {
		t.Errorf("%d of %d asked were answered, the slowest after %v", answered, asked, longest)
	}
}
