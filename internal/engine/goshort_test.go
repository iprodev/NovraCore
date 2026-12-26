// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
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
	if !b.e.steady.kindRests("test", b.p.Chains[b.tlsAt], time.Now()) {
		t.Error("TLS, whose connections are stopped, does not rest")
	}
	if _, answered, asked := b.slowest(3 * time.Second); answered < asked {
		t.Errorf("%d of %d asked were answered", answered, asked)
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
	b.e.raceAfter = 300 * time.Millisecond
	for n, most := range []time.Duration{10 * time.Second, 3 * time.Second} {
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

// Where the network stops each connection after so few packets that short ones are not worth
// it, none is taken for that: the others go on, and a way over DNS, tried last, has the
// session.
func TestWhereShortConnectionsAreNotWorthItTheOthersGoOn(t *testing.T) {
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
		t.Fatalf("connected over %s, and not over short connections", b.e.Status().Chain)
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
	b.askBeside(20 * time.Second)
	began, sshStages := time.Now(), b.p.Chains[b.sshAt].Stages()
	waitFor(t, 20*time.Second, "the session is on SSH", func() bool { return b.e.Status().Chain == sshStages })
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
	ssh := steadyChain(t, "ssh", "192.0.2.1:22", nil)
	chains := []config.Chain{ssh}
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
	e.limitStopped("net", ssh, transport.WayNews{Made: now.Add(-2 * time.Second), Lived: time.Second, Received: 30 << 10, Count: wire.Count{Passed: 50}})
	if few := e.stoppedAfter("net", ssh).Few(); few != 50 {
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

// With what is learned turned off nothing goes over short connections; nor does a way that
// begins in pieces, as making each would take most of what the network lets one carry.
func TestWhatNeverGoesShort(t *testing.T) {
	e := New(Config{})
	chain := func(options string) config.Chain {
		return config.Chain{Exit: config.Stage{Type: "relay"}, Session: &config.Stage{Type: "tls", Options: []byte(options)}, Carrier: config.Stage{Type: "direct"}}
	}
	whole := chain(`{"server":"127.0.0.1:443","key":"a","fragment":null,"hello":{"as":"whole"}}`)
	for _, form := range []string{config.FormPieces, config.FormSNI} {
		c := chain(`{"server":"127.0.0.1:443","key":"a","hello":{"as":"` + form + `"}}`)
		if formOf(c) != form {
			t.Fatalf("%s, not %s", formOf(c), form)
		}
		if e.shortable("net", c) != nil {
			t.Errorf("%s goes over short connections", form)
		}
		if e.stoppedAfter("net", c) != e.stoppedAfter("net", whole) {
			t.Errorf("what is known of %s is not what is of the others", form)
		}
	}
	if e.shortable("net", whole) == nil {
		t.Error("a whole first message does not go over short connections")
	}
	e.ApplyWays(config.WaysSettings{Learn: config.LearnOff})
	if e.shortable("net", whole) != nil {
		t.Error("turned off, it goes over them all the same")
	}
}
