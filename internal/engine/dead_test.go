// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// Three asked in a row with no answer, the first three seconds ago, and next
// to nothing coming: dead. Not with one answered since, nor with something
// coming, nor for what was given up at once.
func TestWhatIsAskedInARow(t *testing.T) {
	start := time.Now()
	at := func(s float64) time.Time { return start.Add(time.Duration(s * float64(time.Second))) }
	for name, tc := range map[string]struct {
		do   func(a *asks)
		came uint64
		want bool
	}{
		"three waiting": {do: func(a *asks) { a.begin(at(0), 0); a.begin(at(1), 0); a.begin(at(2), 0) }, came: 900, want: true},
		"two":           {do: func(a *asks) { a.begin(at(0), 0); a.begin(at(1), 0) }},
		"two waiting, one that ended": {do: func(a *asks) {
			q := a.begin(at(0), 0)
			a.begin(at(1), 0)
			a.begin(at(2), 0)
			a.end(q, askUnanswered, at(3.5), 0)
		}, want: true},
		"one asked just now": {do: func(a *asks) { a.begin(at(0), 0); a.begin(at(1), 0); a.begin(at(3.5), 0) }},
		"one answered since": {do: func(a *asks) {
			a.begin(at(0), 0)
			a.begin(at(1), 0)
			a.begin(at(2), 0)
			a.end(a.begin(at(2), 0), askAnswered, at(2.5), 0)
		}},
		"one answered late": {do: func(a *asks) {
			q := a.begin(at(-2), 0)
			a.begin(at(1), 0)
			a.begin(at(2), 0)
			a.end(q, askAnswered, at(3.9), 0)
		}, want: true},
		"one given up at once": {do: func(a *asks) {
			a.begin(at(0), 0)
			a.begin(at(1), 0)
			a.end(a.begin(at(2), 0), askUnanswered, at(2.2), 0)
		}},
		"one whose way ended": {do: func(a *asks) {
			a.begin(at(0), 0)
			a.begin(at(1), 0)
			a.end(a.begin(at(1), 0), askNeither, at(3.5), 0)
		}},
		"behind a download": {do: func(a *asks) { a.begin(at(0), 0); a.begin(at(1), 0); a.begin(at(2), 0) }, came: 200_000},
	} {
		var a asks
		a.reset(at(-10), 0)
		tc.do(&a)
		if since, dead := a.dead(at(4), tc.came); dead != tc.want || dead && since.After(at(0)) {
			t.Errorf("%s: dead %v since %v", name, dead, since.Sub(start))
		}
	}
	// Over a path on which a word takes two and a half seconds there and back, three that
	// wait for four seconds say nothing yet; for eight, they do.
	var far asks
	far.over(2500 * time.Millisecond)
	far.reset(at(-10), 0)
	for i := range 3 {
		far.begin(at(float64(i)), 0)
	}
	if _, dead := far.dead(at(6), 0); dead {
		t.Error("three that wait for an answer that cannot be there long are taken for unanswered")
	}
	if _, dead := far.dead(at(8), 0); !dead {
		t.Error("three that waited for three times what an answer takes are not taken for unanswered")
	}
	far.end(far.begin(at(8), 0), askAnswered, at(14), 0)
	if _, dead := far.dead(at(14), 0); dead {
		t.Error("an answer that came after six seconds is taken for none")
	}
	for err, want := range map[error]askEnd{
		nil: askAnswered,
		&transport.DialError{Code: transport.DialTimeout, Told: true}: askAnswered,
		&transport.DialError{Code: transport.DialTimeout}:             askUnanswered,
		context.DeadlineExceeded:                                      askUnanswered,
		carrier.ErrNoAnswer:                                           askUnanswered,
		io.EOF:                                                        askNeither,
		errNotConnected:                                               askNeither,
	} {
		if got := howEnded(err); got != want {
			t.Errorf("%v: %v, want %v", err, got, want)
		}
	}
}

// One connection left moves the session; another that answers nothing soon
// after asks for a new session, and is then waited for longer each time.
func TestConnectionsLeftInARow(t *testing.T) {
	var l left
	now := time.Now()
	if !l.notBefore().Before(now) {
		t.Error("the first is waited for")
	}
	if _, move := l.leaving(nil, now); !move || !l.notBefore().Equal(now) {
		t.Errorf("the first: move %v, the next not before %v", move, l.notBefore().Sub(now))
	}
	for _, wait := range []time.Duration{deadWait, 2 * deadWait, 4 * deadWait, deadWaitMax} {
		now = now.Add(20 * time.Second)
		if at := l.notBefore(); at.After(now) {
			now = at
		}
		if _, move := l.leaving(nil, now); move {
			t.Error("one soon after the last moved the session, not a new one")
		}
		if got := l.notBefore().Sub(now); got != wait {
			t.Errorf("the next after %v, want %v", got, wait)
		}
	}
	if l.rests(2, now) {
		t.Error("a way left counts before another answered")
	}
	e, s := &Engine{}, &session{}
	e.blame(s, 2, false, now)
	if !s.left.rests(2, now) || s.left.rests(3, now) || s.left.rests(2, now.Add(deadRest)) || !s.lost[2].Equal(now) {
		t.Error("which ways were left lately")
	}
	if _, move := l.leaving(nil, now.Add(deadWaitMax+2*deadSoon)); !move {
		t.Error("one long after did not move the session")
	}
}

// fetch brings n bytes through the tunnel, so that the connection has
// carried enough to count as one that does.
func (b *kindsBench) fetch(t *testing.T, n int) {
	t.Helper()
	source := serveTCP(t, func(c net.Conn) { c.Write(make([]byte, n)) })
	conn, err := net.DialTimeout("tcp", *b.socks.Load(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	dst, _ := transport.ParseAddress(source)
	if err := socks5.Connect(conn, dst); err != nil {
		t.Fatal(err)
	}
	if got, err := io.Copy(io.Discard, conn); err != nil || got != int64(n) {
		t.Fatalf("fetched %d: %v", got, err)
	}
}

// answersAgain asks as an application does until three in a row are
// answered, and returns how long that took.
func (b *kindsBench) answersAgain(t *testing.T, within time.Duration) time.Duration {
	t.Helper()
	began := time.Now()
	b.askBeside(within)
	time.Sleep(time.Second)
	for time.Since(began) < within {
		if b.ask() && b.ask() && b.ask() {
			return time.Since(began)
		}
	}
	t.Fatalf("nothing is answered %v after the way in use stopped carrying", within)
	return 0
}

// A connection that stays up, its way still bringing a trickle, while
// nothing asked through it is answered: another is made in its place at
// once, the same way, without the user being disconnected. Where those
// trickle too, the session goes on over the way kept ready within seconds.
func TestAConnectionThatAnswersNothingIsLeft(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if b.e.Status().Chain != b.tlsStages {
		t.Skipf("connected over %s", b.e.Status().Chain)
	}
	b.fetch(t, 200<<10)
	time.Sleep(6 * time.Second)
	sub := b.e.Subscribe()
	defer sub.Cancel()

	b.tls.dripNow()
	took := b.answersAgain(t, 25*time.Second)
	t.Logf("answered again after %v, over %s", took.Round(100*time.Millisecond), b.e.Status().Chain)
	if took > 8*time.Second {
		t.Errorf("answered again only after %v", took)
	}

	soon := time.Now().Add(time.Hour)
	b.tls.drip.Store(&soon)
	if b.e.Status().Chain != b.tlsStages {
		t.Skipf("moved to %s before every connection trickled", b.e.Status().Chain)
	}
	took = b.answersAgain(t, 25*time.Second)
	t.Logf("with every connection of the way so, answered again after %v, over %s", took.Round(100*time.Millisecond), b.e.Status().Chain)
	if took > 14*time.Second {
		t.Errorf("answered again only after %v", took)
	}
	if answered, asked := b.askFor(12 * time.Second); answered < asked*9/10 {
		t.Errorf("%d of %d asked were answered after that", answered, asked)
	}
	t.Logf("over %s then", b.e.Status().Chain)
	for {
		select {
		case u := <-sub.C:
			if u.Status != nil && u.Status.State != StateConnected {
				t.Errorf("the engine was %s meanwhile", u.Status.StateName)
			}
			continue
		default:
		}
		break
	}
}

// With no other way, the connection is made again, on the same way, with
// what is asked answered soon.
func TestTheOnlyWayThatAnswersNothingIsMadeAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	b.p.Chains = []config.Chain{b.p.Chains[b.tlsAt]}
	b.connect(t)
	b.fetch(t, 200<<10)
	time.Sleep(6 * time.Second)
	b.tls.dripNow()
	took := b.answersAgain(t, 25*time.Second)
	t.Logf("answered again after %v", took.Round(100*time.Millisecond))
	if took > 16*time.Second {
		t.Errorf("answered again only after %v", took)
	}
}

// Every way of the line held up for a few seconds, as some lines do every
// few minutes: nothing is left, and nothing counted.
func TestALineThatStallsIsNotLeft(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	chain := b.e.Status().Chain
	b.fetch(t, 200<<10)
	time.Sleep(6 * time.Second)
	for range 2 {
		stallFor(9*time.Second, b.tls, b.x, b.ssh)
		if took := b.answersAgain(t, 25*time.Second); took > 14*time.Second {
			t.Errorf("answered again only after %v", took)
		}
		time.Sleep(2 * time.Second)
	}
	if c := b.e.Status().Chain; c != chain {
		t.Errorf("moved from %s to %s", chain, c)
	}
	for i, c := range b.p.Chains {
		if tl := b.e.tally("test", c, time.Now()); tl.Failed > 0 || tl.Young > 0 {
			t.Errorf("chain %d: %+v", i, tl)
		}
	}
}
