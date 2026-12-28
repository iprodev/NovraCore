// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/wire"
)

// orderBench is an engine on a network, with what it saw of a profile's
// ways there.
type orderBench struct {
	e      *Engine
	net    string
	ip     netip.Addr
	chains []config.Chain
	now    time.Time
}

func newOrderBench(t *testing.T, chains ...config.Chain) *orderBench {
	t.Helper()
	b := &orderBench{e: New(Config{}), net: "fixed 58224", ip: netip.MustParseAddr("203.0.113.30"), chains: chains, now: time.Now()}
	b.e.status.Network = b.net
	return b
}

func (b *orderBench) made(i int) {
	b.e.steady.news(b.net, b.chains[i], transport.WayNews{Addr: b.ip}, b.now)
}

func (b *orderBench) held(i int) {
	b.e.steady.news(b.net, b.chains[i], transport.WayNews{Held: true, Addr: b.ip}, b.now)
}

// youngTwice has chain i's ways lost young twice in a row: its kind rests
// at its address.
func (b *orderBench) youngTwice(i int) {
	b.young(i)
	b.now = b.now.Add(10 * time.Second)
	b.young(i)
}

func (b *orderBench) young(i int) {
	b.made(i)
	b.e.steady.news(b.net, b.chains[i], transport.WayNews{Lost: true, Addr: b.ip, Lived: time.Second, Counted: true}, b.now)
}

// The way kept ready beside the chosen one: a kind other than the chosen
// one's that held here; then another not tried here; then the chosen kind,
// in another form, and last the chosen chain itself. Never a kind that
// rests, nor one lost young here, nor a way over DNS.
func TestTheReadyWayIsAnotherKind(t *testing.T) {
	b := newOrderBench(t,
		steadyChain(t, "tls", "203.0.113.30:443", map[string]any{"fragment": false}), // 0 chosen
		steadyChain(t, "tls", "203.0.113.30:443", map[string]any{"fragment": true}),  // 1 another form
		steadyChain(t, "quic", "203.0.113.30:443", nil),                              // 2 not tried here
		steadyChain(t, "ssh", "203.0.113.30:22", nil),                                // 3 held here
		steadyChain(t, "xhttp", "203.0.113.30:2053", nil),                            // 4 lost young here
		steadyChain(t, "reality", "203.0.113.30:8443", nil),                          // 5 rests
		steadyChain(t, "noise-kcp", "", map[string]any{"zone": "t.example.org"}),     // 6 over DNS
	)
	b.made(0)
	b.held(0)
	b.made(3)
	b.held(3)
	b.young(4)
	b.youngTwice(5)
	at := lookReply{index: 0, profile: config.Profile{Chains: b.chains}}
	var extras []*extra
	for _, want := range []int{3, 2, 1, 0} {
		got := b.e.nextWay(at, config.WaysStandby, extras, nil, nil, b.now)
		if got != want {
			t.Fatalf("with %d kept ready the next is %d, not %d", len(extras), got, want)
		}
		if got != at.index {
			extras = append(extras, &extra{index: got})
		}
	}
	if got := b.e.nextWay(at, config.WaysSplit, nil, nil, nil, b.now); got != 0 {
		t.Errorf("split begins with the chosen chain, not %d", got)
	}
	// The chosen chain over DNS: the kinds that held here first, and it
	// is never kept again beside itself.
	at.index = 6
	if got := b.e.nextWay(at, config.WaysStandby, nil, nil, nil, b.now); got != 0 {
		t.Errorf("the chosen chain over DNS, the first kept is %d, not 0", got)
	}
}

// The way kept ready is of another family than the chosen one's where one can
// be, not another over QUIC beside one over QUIC, though that held here; and
// of those, one to another address before one to its own, through a CDN or to
// another address of the server's; one that did not connect there is not
// tried again and again.
func TestTheReadyWayIsAtAnotherAddress(t *testing.T) {
	b := newOrderBench(t,
		steadyChain(t, "quic", "203.0.113.30:443", map[string]any{"first": "dns"}),              // 0 chosen
		steadyChain(t, "quic", "203.0.113.30:443", nil),                                         // 1 held, same address
		steadyChain(t, "ssh", "203.0.113.30:22", nil),                                           // 2 not tried, same address
		steadyChain(t, "cdn", "cdn.example.org:443", map[string]any{"host": "cdn.example.org"}), // 3 not tried, elsewhere
		steadyChain(t, "tls", "198.51.100.9:443", nil),                                          // 4 not tried, elsewhere
	)
	b.made(0)
	b.held(0)
	b.made(1)
	b.held(1)
	at := lookReply{index: 0, profile: config.Profile{Chains: b.chains}}
	resting := map[int]time.Time{}
	for _, want := range []int{3, 4, 2, 1, 0} {
		if got := b.e.nextWay(at, config.WaysStandby, nil, nil, resting, b.now); got != want {
			t.Fatalf("with %d that could not be made, the next is %d, not %d", len(resting), got, want)
		}
		resting[want] = b.now.Add(time.Minute)
	}
	// On the way through the CDN, the ready one is to the server itself.
	at.index = 3
	if got := b.e.nextWay(at, config.WaysStandby, nil, nil, nil, b.now); got != 0 {
		t.Errorf("beside the way through the CDN: %d, not 0", got)
	}
}

// Where an address rests as a whole, the ways to it of kinds that did not
// hold on the network wait behind the ways over DNS when connecting, those
// not tried there first; a kind that held is not held back by it, and a
// way over DNS is never raced before one of a kind that held. Off a way
// over DNS, they are tried one at a time before the kinds that rest, each
// of which once in its rest, in one form.
func TestAnAddressThatRests(t *testing.T) {
	b := newOrderBench(t,
		steadyChain(t, "reality", "203.0.113.30:8443", nil),                                     // 0 rests
		steadyChain(t, "quic", "203.0.113.30:443", map[string]any{"first": "dns"}),              // 1 rests
		steadyChain(t, "ssh", "203.0.113.30:22", nil),                                           // 2 not tried here
		steadyChain(t, "webrtc", "203.0.113.30:443", nil),                                       // 3 held here
		steadyChain(t, "noise-kcp", "", map[string]any{"zone": "t.example.org"}),                // 4 over DNS
		steadyChain(t, "cdn", "cdn.example.org:443", map[string]any{"host": "cdn.example.org"}), // 5 elsewhere
		steadyChain(t, "reality", "203.0.113.30:8443", map[string]any{"short_id": "ab"}),        // 6 rests, another form
		steadyChain(t, "xhttp", "203.0.113.30:2053", nil),                                       // 7 tried, did not hold
	)
	// On a network where nothing held at the address before, two kinds
	// rest there: the address rests.
	b.youngTwice(0)
	b.now = b.now.Add(10 * time.Second)
	b.youngTwice(1)
	b.made(7)
	if !b.e.steady.addrRests(b.net, b.chains[2], b.now) {
		t.Fatal("the address does not rest")
	}
	// WebRTC held there since, on another address of the server's; its
	// kind held on the network.
	other := steadyChain(t, "webrtc", "198.51.100.9:443", nil)
	b.e.steady.news(b.net, other, transport.WayNews{Held: true, Addr: netip.MustParseAddr("198.51.100.9")}, b.now)

	all := []int{0, 1, 2, 3, 4, 5, 6, 7}
	first, later := b.e.split(b.net, b.chains, all, b.now)
	if !slices.Equal(first, []int{3, 5, 4}) || !slices.Equal(later, []int{2, 7, 0, 1}) {
		t.Errorf("raced first %v, then %v", first, later)
	}
	// Off DNS: the kind that held, the ones not tried there, the others,
	// and last, once in its rest, a kind that rests, in a form not lost
	// young lately.
	if got := b.e.exitOrder(b.net, b.chains, 4, b.now); !slices.Equal(got, []int{3, 2, 5, 7, 6}) {
		t.Errorf("off DNS, tried in order %v", got)
	}
	b.e.steady.triedResting(b.net, b.chains[0], b.now)
	if got := b.e.exitOrder(b.net, b.chains, 4, b.now); slices.Contains(got, 0) || slices.Contains(got, 6) {
		t.Errorf("a kind that rests is tried twice in its rest: %v", got)
	}
}

// Off a kind of way that does not hold, the session moves to one of a kind
// that held, then one not tried, then the others, never to a way
// lost young lately; and to tell a
// stopped way from a stalling line, the way made beside silent ones is of a
// kind none of them is, held first, then not tried; then their kinds at
// other addresses; and the chosen chain again, unless it is over DNS. None
// over DNS: one is made beside them all.
func TestMovingAndTrying(t *testing.T) {
	b := newOrderBench(t,
		steadyChain(t, "tls", "203.0.113.30:443", nil),                           // 0 chosen, stopped
		steadyChain(t, "xhttp", "203.0.113.30:2053", nil),                        // 1 not tried here
		steadyChain(t, "ssh", "203.0.113.30:22", nil),                            // 2 held here
		steadyChain(t, "noise-kcp", "", map[string]any{"zone": "t.example.org"}), // 3 over DNS
		steadyChain(t, "tls", "198.51.100.9:443", nil),                           // 4 the same kind elsewhere
		steadyChain(t, "reality", "203.0.113.30:8443", nil),                      // 5 lost young here
	)
	b.made(2)
	b.held(2)
	b.young(5)
	if got := b.e.moveOrder(b.net, b.chains, 0, nil, b.now); !slices.Equal(got, []int{2, 1, 4}) {
		t.Errorf("moved to, in order: %v", got)
	}
	silent := []string{"203.0.113.30 tls"}
	if got := b.e.trialOrder(b.net, b.chains, 0, silent, b.now); !slices.Equal(got, []int{2, 1, 4, 0}) {
		t.Errorf("tried beside the silent ways, in order: %v", got)
	}
	// On DNS, the ways not over DNS, but not the DNS chain again: its
	// pool tells a stalled line from resolvers that stop, and a second
	// link would ask the same services.
	if got := b.e.trialOrder(b.net, b.chains, 3, nil, b.now); slices.Contains(got, 3) || len(got) == 0 {
		t.Errorf("tried beside a silent way over DNS, in order: %v", got)
	}
}

// A kind whose way carried little and was given up, on a network where a
// way over DNS carried much, comes after the ways over DNS: behind them
// when connecting, after them when moving; for a while it is not made
// beside the connection, nor tried to leave DNS or in a trial, and then it
// is tried for those last. A kind that carried much since, or one not over
// a network where DNS carried, keeps its place.
func TestKindsThatCarryLittleComeAfterDNS(t *testing.T) {
	b := newOrderBench(t,
		steadyChain(t, "xhttp", "203.0.113.30:2053", nil),                        // 0 carries little
		steadyChain(t, "tls", "203.0.113.30:443", nil),                           // 1 held
		steadyChain(t, "quic", "203.0.113.30:443", nil),                          // 2 not tried
		steadyChain(t, "noise-kcp", "", map[string]any{"zone": "t.example.org"}), // 3 over DNS
	)
	b.made(0)
	b.held(0)
	b.made(1)
	b.held(1)
	b.e.noteCarried(b.net, b.chains, b.chains[0], false, b.now.Add(-2*time.Minute))
	tries := []int{0, 1, 2, 3}

	// DNS has not carried here: nothing changes.
	first, later := b.e.split(b.net, b.chains, tries, b.now)
	if !slices.Contains(first, 0) || len(later) != 0 {
		t.Fatalf("with no way over DNS that carried here: first %v, later %v", first, later)
	}

	b.e.noteCarried(b.net, b.chains, b.chains[3], true, b.now.Add(-3*time.Minute))
	first, later = b.e.split(b.net, b.chains, tries, b.now)
	if !slices.Equal(first, []int{1, 2, 3}) || !slices.Equal(later, []int{0}) {
		t.Errorf("connecting: first %v, later %v; want [1 2 3], [0]", first, later)
	}
	if got := b.e.moveOrder(b.net, b.chains, 1, nil, b.now); !slices.Equal(got, []int{2, 0}) {
		t.Errorf("moving off 1: %v, want [2 0]", got)
	}
	if got := b.e.exitOrder(b.net, b.chains, 3, b.now); slices.Contains(got, 0) {
		t.Errorf("leaving DNS tries the kind that carried little lately: %v", got)
	}
	at := lookReply{index: 3, profile: config.Profile{Chains: b.chains}}
	for _, i := range []int{
		b.e.nextWay(at, config.WaysStandby, []*extra{{index: 1}, {index: 2}}, nil, nil, b.now),
		b.e.nextWay(lookReply{index: 1, profile: at.profile}, config.WaysStandby, []*extra{{index: 2}}, nil, nil, b.now),
	} {
		if i == 0 {
			t.Errorf("the kind that carried little lately is made beside the connection")
		}
	}
	if got := b.e.trialOrder(b.net, b.chains, 1, []string{"203.0.113.30 tls"}, b.now); slices.Contains(got, 0) {
		t.Errorf("a trial takes the kind that carried little lately: %v", got)
	}

	// Some while later, it is tried to leave DNS, last.
	later1 := b.now.Add(smallRetry + time.Minute)
	if got := b.e.exitOrder(b.net, b.chains, 3, later1); len(got) == 0 || got[len(got)-1] != 0 {
		t.Errorf("an hour on, leaving DNS: %v, want the kind that carried little last", got)
	}

	// It carried much since: back in its place.
	b.e.noteCarried(b.net, b.chains, b.chains[0], true, b.now.Add(-time.Minute))
	if first, _ := b.e.split(b.net, b.chains, tries, b.now); !slices.Contains(first, 0) {
		t.Errorf("having carried much since, it is not raced first: %v", first)
	}

	// A way lost having had little from the far end counts the same,
	// whatever it sent.
	b.e.wayNews(&session{}, b.chains[0])(transport.WayNews{Lost: true, Counted: true, Carried: 90 << 10, Received: 20 << 10, Addr: b.ip})
	if little, _ := b.e.carriesLittle(b.net, b.chains, b.chains[0], time.Now()); !little {
		t.Errorf("a way lost after 20 KiB does not make its kind one that carries little")
	}
}

// Beside a session that goes over short connections one that carries on is looked for: of
// the ways that are not known to be stopped so, one of another family than those being made
// first; and those that failed here, which are not tried again beside another session, last.
func TestTheOthersBesideShortConnections(t *testing.T) {
	b := newOrderBench(t,
		steadyChain(t, "cdn", "cdn.example.org:443", map[string]any{"host": "cdn.example.org", "fragment": nil, "hello": map[string]any{"as": "whole"}}), // 0 chosen
		steadyChain(t, "scrambled", "203.0.113.30:9443", nil),                       // 1 failed here
		steadyChain(t, "quic", "203.0.113.30:443", nil),                             // 2 not tried
		steadyChain(t, "quic", "203.0.113.30:443", map[string]any{"first": "stun"}), // 3 not tried
		steadyChain(t, "reality", "203.0.113.30:8443", nil),                         // 4 stopped as the chosen one is
		steadyChain(t, "ssh", "203.0.113.30:22", nil),                               // 5 not tried
	)
	b.e.note(b.net, b.chains[1], failedOnce, b.now)
	at := lookReply{index: 0, profile: config.Profile{Chains: b.chains}}
	inTurn := func() (order []int) {
		making := map[int]bool{}
		for range b.chains {
			i := b.e.nextWay(at, config.WaysStandby, nil, making, nil, b.now)
			if i < 0 {
				break
			}
			order, making[i] = append(order, i), true
		}
		return order
	}
	if got, want := inTurn(), []int{2, 5, 4, 3, 0}; !slices.Equal(got, want) {
		t.Errorf("beside one connection the others are made in the order %v, not %v", got, want)
	}
	for _, i := range []int{0, 4} {
		b.e.limitStopped(b.net, b.chains[i], transport.WayNews{Made: b.now.Add(-2 * time.Second), Lived: time.Second, Received: 30 << 10, Count: wire.Count{Passed: 50}})
	}
	if !b.e.shortable(b.net, b.chains[0]).GoShort() {
		t.Fatal("the chosen way does not go over short connections")
	}
	if got, want := inTurn(), []int{2, 5, 3, 1}; !slices.Equal(got, want) {
		t.Errorf("beside short connections the others are made in the order %v, not %v", got, want)
	}
	// Where the server takes none, the session goes over a connection as before.
	b.e.saidTakes(b.chains[0].Peer(), false)
	if got, want := inTurn(), []int{2, 5, 4, 3, 0}; !slices.Equal(got, want) {
		t.Errorf("with a server that takes no short connections the others are made in the order %v, not %v", got, want)
	}
}

// Of the kinds that brought little where a way over DNS carried, those known to be stopped
// after few packets are of use over short connections: one of each is tried ahead of the ways
// over DNS, where the server takes such or never said; not where each carries too little for
// that, nor in pieces, as none goes over such then.
func TestThoseThatGoOverShortConnectionsComeBeforeDNS(t *testing.T) {
	cdn := func(form string) config.Chain {
		return steadyChain(t, "cdn", "cdn.example.org:443", map[string]any{"host": "cdn.example.org", "fragment": nil, "hello": map[string]any{"as": form}})
	}
	reality := func(fragment any) config.Chain {
		return steadyChain(t, "reality", "203.0.113.30:8443", map[string]any{"fragment": fragment})
	}
	chains := []config.Chain{
		cdn("whole"),   // 0
		cdn("split"),   // 1
		reality(true),  // 2 in pieces
		reality(false), // 3 whole
		reality(map[string]any{"name_only": true, "size": 1}),                    // 4 its name in pieces
		steadyChain(t, "tls", "203.0.113.30:443", nil),                           // 5 carries on, as far as is known
		steadyChain(t, "noise-kcp", "", map[string]any{"zone": "t.example.org"}), // 6 over DNS
	}
	tries := []int{0, 1, 2, 3, 4, 5, 6}
	for _, one := range []struct {
		what         string
		packets      int
		says, takes  bool
		first, later []int
	}{
		{"a server that never said", 50, false, false, []int{0, 3, 5, 6}, []int{1, 2, 4}},
		{"one that takes short connections", 50, true, true, []int{0, 3, 5, 6}, []int{1, 2, 4}},
		{"one that takes none", 50, true, false, []int{5, 6}, []int{0, 1, 2, 3, 4}},
		{"each stopped after too few packets", 20, true, true, []int{5, 6}, []int{0, 1, 2, 3, 4}},
	} {
		b := newOrderBench(t, chains...)
		b.e.noteCarried(b.net, chains, chains[6], true, b.now.Add(-3*time.Minute))
		for _, c := range chains[:5] {
			b.e.noteCarried(b.net, chains, c, false, b.now.Add(-2*time.Minute))
		}
		for _, i := range []int{0, 3} {
			b.e.limitStopped(b.net, chains[i], transport.WayNews{Made: b.now.Add(-2 * time.Second), Lived: time.Second, Received: uint64(one.packets) * 600, Count: wire.Count{Passed: one.packets}})
		}
		if one.says {
			b.e.saidTakes(chains[0].Peer(), one.takes)
		}
		first, later := b.e.split(b.net, chains, tries, b.now)
		if !slices.Equal(first, one.first) || !slices.Equal(later, one.later) {
			t.Errorf("%s: first %v, later %v; want %v, %v", one.what, first, later, one.first, one.later)
		}
	}
}

// Off a way that does not hold, those of use over short connections come right after the kinds
// that held: one of each kind on the wire, the next form of it once that one was tried and
// rests, though their ways were lost young before. One in pieces does not go so, and none does
// while the short ones of others were of no use one after another. Off DNS it is the same, of
// each server.
func TestThoseOfUseOverShortConnectionsComeRightAfterThoseThatHeld(t *testing.T) {
	cdn := func(kind, form string) config.Chain {
		return steadyChain(t, kind, "cdn.example.org:443", map[string]any{"host": "cdn.example.org", "fragment": nil, "hello": map[string]any{"as": form}})
	}
	b := newOrderBench(t,
		cdn("cdn", "whole"),                             // 0 chosen, each of its connections stopped
		steadyChain(t, "quic", "203.0.113.30:443", nil), // 1 not tried here
		cdn("cdn", "decoy"),                             // 2
		cdn("cdn", "split"),                             // 3
		cdn("xhttp", "whole"),                           // 4 stopped so too
		cdn("xhttp", "split"),                           // 5
		steadyChain(t, "ssh", "203.0.113.30:22", nil),   // 6 held here
		steadyChain(t, "noise-kcp", "", map[string]any{"zone": "t.example.org"}), // 7 over DNS
	)
	b.made(6)
	b.held(6)
	stopped := func(i, packets int) {
		b.e.limitStopped(b.net, b.chains[i], transport.WayNews{Made: time.Now(), Lived: time.Second, Received: uint64(packets) * 600, Count: wire.Count{Passed: packets}})
	}
	stopped(0, 126)
	stopped(4, 140)
	b.e.helloStopped(b.net, b.chains[0], "") // the forms that hide its name are in use from now on
	b.e.helloStopped(b.net, b.chains[4], "")
	b.young(2)
	moves := func(resting ...int) []int {
		return b.e.moveOrder(b.net, b.chains, 0, func(i int) bool { return slices.Contains(resting, i) }, b.now)
	}
	if got := moves(); !slices.Equal(got, []int{6, 4, 2, 1}) {
		t.Errorf("moved to, in order: %v", got)
	}
	if got := moves(2); !slices.Equal(got, []int{6, 4, 3, 1}) {
		t.Errorf("once one form came to nothing: %v", got)
	}
	if got := moves(2, 3, 4); !slices.Equal(got, []int{6, 5, 1}) {
		t.Errorf("once every form of the one kind did, and one of the other: %v", got)
	}
	if got := b.e.exitOrder(b.net, b.chains, 7, b.now); !slices.Equal(got, []int{6, 0, 4, 1}) {
		t.Errorf("off DNS: %v", got)
	}
	// What they were stopped after is the way's own: one that is stopped after too few packets
	// is of no use, and says nothing of the others.
	stopped(2, 20)
	if got := moves(); !slices.Equal(got[:3], []int{6, 4, 3}) {
		t.Errorf("one form stopped after 20 packets: %v", got)
	}
	for _, i := range []int{0, 3, 4} {
		lim := b.e.shortable(b.net, b.chains[i])
		if !lim.GoShort() {
			t.Fatalf("%d does not go over short connections", i)
		}
		lim.NoShort()
	}
	if got := moves(); slices.Contains(got[:2], 5) || got[0] != 6 {
		t.Errorf("three ways' were of no use, and the next is tried at once: %v", got)
	}
}
