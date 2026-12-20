// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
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
	b := &orderBench{e: New(Config{}), net: "fixed 58224", ip: netip.MustParseAddr("57.128.222.30"), chains: chains, now: time.Now()}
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
		steadyChain(t, "tls", "57.128.222.30:443", map[string]any{"fragment": false}), // 0 chosen
		steadyChain(t, "tls", "57.128.222.30:443", map[string]any{"fragment": true}),  // 1 another form
		steadyChain(t, "quic", "57.128.222.30:443", nil),                              // 2 not tried here
		steadyChain(t, "ssh", "57.128.222.30:22", nil),                                // 3 held here
		steadyChain(t, "xhttp", "57.128.222.30:2053", nil),                            // 4 lost young here
		steadyChain(t, "reality", "57.128.222.30:8443", nil),                          // 5 rests
		steadyChain(t, "noise-kcp", "", map[string]any{"zone": "t.example.org"}),      // 6 over DNS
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
		got := b.e.nextWay(at, config.WaysStandby, extras, nil, b.now)
		if got != want {
			t.Fatalf("with %d kept ready the next is %d, not %d", len(extras), got, want)
		}
		if got != at.index {
			extras = append(extras, &extra{index: got})
		}
	}
	if got := b.e.nextWay(at, config.WaysSplit, nil, nil, b.now); got != 0 {
		t.Errorf("split begins with the chosen chain, not %d", got)
	}
	// The chosen chain over DNS: the kinds that held here first, and it
	// is never kept again beside itself.
	at.index = 6
	if got := b.e.nextWay(at, config.WaysStandby, nil, nil, b.now); got != 0 {
		t.Errorf("the chosen chain over DNS, the first kept is %d, not 0", got)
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
		steadyChain(t, "reality", "57.128.222.30:8443", nil),                                    // 0 rests
		steadyChain(t, "quic", "57.128.222.30:443", map[string]any{"first": "dns"}),             // 1 rests
		steadyChain(t, "ssh", "57.128.222.30:22", nil),                                          // 2 not tried here
		steadyChain(t, "webrtc", "57.128.222.30:443", nil),                                      // 3 held here
		steadyChain(t, "noise-kcp", "", map[string]any{"zone": "t.example.org"}),                // 4 over DNS
		steadyChain(t, "cdn", "cdn.example.org:443", map[string]any{"host": "cdn.example.org"}), // 5 elsewhere
		steadyChain(t, "reality", "57.128.222.30:8443", map[string]any{"short_id": "ab"}),       // 6 rests, another form
		steadyChain(t, "xhttp", "57.128.222.30:2053", nil),                                      // 7 tried, did not hold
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
// that held, then one not tried, then the others, then DNS, never to a way
// lost young lately; and to tell a
// stopped way from a stalling line, the way made beside silent ones is of a
// kind none of them is, held first, then not tried; then their kinds at
// other addresses; and last the chosen chain again, unless it is over DNS.
func TestMovingAndTrying(t *testing.T) {
	b := newOrderBench(t,
		steadyChain(t, "tls", "57.128.222.30:443", nil),                          // 0 chosen, stopped
		steadyChain(t, "xhttp", "57.128.222.30:2053", nil),                       // 1 not tried here
		steadyChain(t, "ssh", "57.128.222.30:22", nil),                           // 2 held here
		steadyChain(t, "noise-kcp", "", map[string]any{"zone": "t.example.org"}), // 3 over DNS
		steadyChain(t, "tls", "198.51.100.9:443", nil),                           // 4 the same kind elsewhere
		steadyChain(t, "reality", "57.128.222.30:8443", nil),                     // 5 lost young here
	)
	b.made(2)
	b.held(2)
	b.young(5)
	if got := b.e.moveOrder(b.net, b.chains, 0, b.now); !slices.Equal(got, []int{2, 1, 4, 3}) {
		t.Errorf("moved to, in order: %v", got)
	}
	silent := []string{"57.128.222.30 tls"}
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
