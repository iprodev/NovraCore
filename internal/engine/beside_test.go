// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
)

// soonDNS has a way over DNS have its turn in connecting after first, wait for waits, and be
// tried again after again, for a test.
func soonDNS(t *testing.T, first, waits, again time.Duration) {
	f, w, a := dnsFirst, dnsWaits, dnsAgain
	setKnobs(func() { dnsFirst, dnsWaits, dnsAgain = first, waits, again })
	t.Cleanup(func() { setKnobs(func() { dnsFirst, dnsWaits, dnsAgain = f, w, a }) })
}

// Connecting, the ways over DNS begin once the others were tried for a while, or came to
// nothing; one that is up waits a little for them, and then has the session while they go on;
// and whatever fails is told of both.
func TestDNSConnectsBesideTheOthers(t *testing.T) {
	const ms = time.Millisecond
	soonDNS(t, 100*ms, 80*ms, time.Second)
	no := errors.New("nothing came")
	type end struct {
		after time.Duration
		up    bool
	}
	for _, tc := range []struct {
		what string
		dns  []end // by chain, from 10 on
		// others is how the race of the others ends.
		others end
		// byDNS: the session begins over DNS; index, over which chain, -1 for none; failures,
		// how many are told of; and within, how soon and how late it is over.
		byDNS    bool
		index    int
		failures int
		within   [2]time.Duration
	}{
		{"another connects at once", []end{{0, true}}, end{20 * ms, true}, false, 1, 0, [2]time.Duration{20 * ms, 90 * ms}},
		{"another connects after the one over DNS", []end{{20 * ms, true}}, end{160 * ms, true}, false, 1, 0, [2]time.Duration{160 * ms, 195 * ms}},
		{"none does in time", []end{{20 * ms, true}}, end{time.Second, true}, true, 10, 0, [2]time.Duration{200 * ms, 400 * ms}},
		{"the others come to nothing at once", []end{{20 * ms, true}}, end{10 * ms, false}, true, 10, 1, [2]time.Duration{30 * ms, 95 * ms}},
		{"and while the one over DNS waits", []end{{20 * ms, true}}, end{140 * ms, false}, true, 10, 1, [2]time.Duration{140 * ms, 195 * ms}},
		{"the first over DNS does not connect", []end{{10 * ms, false}, {10 * ms, true}}, end{5 * ms, false}, true, 11, 1, [2]time.Duration{25 * ms, 95 * ms}},
		{"nothing connects", []end{{50 * ms, false}}, end{10 * ms, false}, false, -1, 2, [2]time.Duration{60 * ms, 200 * ms}},
		{"nothing connects, the others last", []end{{10 * ms, false}}, end{200 * ms, false}, false, -1, 2, [2]time.Duration{200 * ms, 400 * ms}},
		{"there is none over DNS", nil, end{150 * ms, false}, false, -1, 1, [2]time.Duration{150 * ms, 300 * ms}},
	} {
		e := &Engine{log: quietLog(), raceAfter: 50 * ms}
		s := &session{}
		s.ctx, s.cancel = context.WithCancel(t.Context())
		others := make(chan raced, 1)
		go func() {
			time.Sleep(tc.others.after)
			o := raced{Result: chain.Result{Index: -1}, ok: true}
			if tc.others.up {
				o.Index, o.Chain = 1, &chain.Chain{}
			} else {
				o.Failures = []chain.Failure{{Index: 1, Err: no}}
			}
			others <- o
		}()
		var dns []int
		for i := range tc.dns {
			dns = append(dns, 10+i)
		}
		began := time.Now()
		try := func(ctx context.Context, i int) (*chain.Chain, error) {
			if i < 10 {
				t.Errorf("%s: chain %d is tried as one over DNS", tc.what, i)
			}
			select {
			case <-time.After(tc.dns[i-10].after):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if !tc.dns[i-10].up {
				return nil, no
			}
			return &chain.Chain{}, nil
		}
		o, byDNS := e.withDNS(s.ctx, s, dns, nil, try, others, nil, nil)
		took := time.Since(began)
		index := -1
		switch {
		case byDNS.Chain != nil:
			index = byDNS.Index
			o = <-others // it is told yet
		case o.Chain != nil:
			index = o.Index
		}
		if (byDNS.Chain != nil) != tc.byDNS || index != tc.index || !o.ok || len(o.Failures) != tc.failures {
			t.Errorf("%s: by DNS %v, over %d, the others ok %v with %d failures; want %v, %d, %d", tc.what, byDNS.Chain != nil, index, o.ok, len(o.Failures), tc.byDNS, tc.index, tc.failures)
		}
		if took < tc.within[0] || took > tc.within[1]+100*ms {
			t.Errorf("%s: over after %v, not within %v", tc.what, took, tc.within)
		}
		s.cancel()
		s.work.Wait()
	}
}

// Called off, connecting comes to nothing, and what was being made over DNS is closed.
func TestConnectingWithDNSIsCalledOff(t *testing.T) {
	soonDNS(t, 0, time.Hour, time.Second)
	e := &Engine{log: quietLog(), raceAfter: time.Second}
	s := &session{}
	s.ctx, s.cancel = context.WithCancel(t.Context())
	defer s.cancel()
	ctx, off := context.WithCancel(s.ctx)
	others := make(chan raced, 1)
	context.AfterFunc(ctx, func() { others <- raced{Result: chain.Result{Index: -1}} })
	time.AfterFunc(50*time.Millisecond, off)
	o, byDNS := e.withDNS(ctx, s, []int{3}, nil, func(ctx context.Context, i int) (*chain.Chain, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}, others, nil, nil)
	if o.ok || o.Chain != nil || byDNS.Chain != nil {
		t.Errorf("called off, it ends with %+v, %+v", o, byDNS)
	}
	s.work.Wait()
}

// The race over, one of the others that comes up over short connections has the session, before
// one over DNS does.
func TestOneOverShortConnectionsComesBeforeDNS(t *testing.T) {
	soonDNS(t, 0, time.Hour, time.Second)
	e := &Engine{log: quietLog(), raceAfter: time.Second}
	s := &session{}
	s.ctx, s.cancel = context.WithCancel(t.Context())
	defer s.cancel()
	others, up := make(chan raced, 1), make(chan struct{})
	others <- raced{Result: chain.Result{Index: -1, Failures: []chain.Failure{{Index: 1}}}, ok: true}
	time.AfterFunc(50*time.Millisecond, func() { close(up) })
	o, byDNS := e.withDNS(s.ctx, s, []int{3}, nil, func(ctx context.Context, i int) (*chain.Chain, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}, others, up, func(o raced) raced {
		o.Index, o.Chain, o.overShort = 2, &chain.Chain{}, true
		return o
	})
	if !o.ok || o.Index != 2 || !o.overShort || len(o.Failures) != 1 || byDNS.Chain != nil {
		t.Errorf("it ends with %+v, %+v", o, byDNS)
	}
	s.work.Wait()
}

// What the server is told of a way over DNS made beside the others in trouble: how long after
// that began it was up, or given up; and of a way over short connections that were of no use,
// for how long it is left.
func TestWhatIsToldOfDNSBesideAndOfNoUse(t *testing.T) {
	dns := novraChain(t, "noise-kcp", map[string]any{"zone": "t.example.org"})
	for _, err := range []error{nil, context.DeadlineExceeded} {
		try, ok := tryOf(dns, attempt{took: 2 * time.Second, err: err, trouble: 3400 * time.Millisecond})
		if !ok || try.OK != (err == nil) || try.TroubleMS != 3400 {
			t.Errorf("told %+v", try)
		}
	}
	if try, _ := tryOf(dns, attempt{took: time.Second}); try.TroubleMS != 0 {
		t.Errorf("of one that was not made in trouble it is told %d ms", try.TroubleMS)
	}
	e := New(Config{Network: func() string { return "wifi 1a2b" }})
	c := novraChain(t, "cdn", map[string]any{"host": "cdn.example.org", "fragment": nil, "hello": map[string]any{"as": config.FormSplit}})
	lim := e.limitsOf("wifi 1a2b", c)
	if e.limitTold("wifi 1a2b", c, nil) != nil {
		t.Error("something is told of a way of which nothing was learned")
	}
	lim.NoShort()
	if l := e.limitTold("wifi 1a2b", c, nil); l == nil || l.NoShort != 2 {
		t.Errorf("of one whose short connections were of no use it is told %+v", l)
	}
}

// Which way over DNS is made beside the others is the next one's turn each time, of the server
// in use alone, and none that is turned off.
func TestWhichWayOverDNSIsMadeBeside(t *testing.T) {
	zone := func(name string) config.Chain {
		return novraChain(t, "noise-kcp", map[string]any{"zone": name})
	}
	off, elsewhere := zone("off.example.org"), novraChain(t, "noise-kcp", map[string]any{"zone": "o.example.org", "server_key": "b3RoZXI="})
	off.Off = true
	chains := []config.Chain{novraChain(t, "tls", map[string]any{"server": "s.example.org:443"}), off, zone("a.example.org"), elsewhere, zone("b.example.org")}
	e := New(Config{Network: func() string { return "wifi 1a2b" }})
	var got []int
	for tried := range 3 {
		s := &session{}
		s.ctx, s.cancel = context.WithCancel(t.Context())
		b := &besideDNS{e: e, s: s, tried: tried, at: lookReply{index: 0, profile: config.Profile{Chains: chains}}}
		got = append(got, b.next(time.Now()))
		b.at.index = 2
		if i := b.next(time.Now()); i >= 0 {
			t.Errorf("on a way over DNS another is made beside it: %d", i)
		}
		s.cancel()
	}
	if !slices.Equal(got, []int{2, 4, 2}) {
		t.Errorf("made beside the others, one after another: %v", got)
	}
}
