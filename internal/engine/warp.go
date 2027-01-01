// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/redact"
	nsession "github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
	"github.com/iprodev/novracore/internal/warp/places"
)

// How WARP is reached. Its endpoints are many, at the same addresses for everyone,
// and a network that stops some of them, or stops connections by how they begin,
// may let a handshake with one through and nothing after its first packets. So a
// chain that reaches WARP straight over the network is built through one way after
// another, an endpoint and how the flow to it begins (discover.Way), until one
// carries as much as a way of a server's has to (prove.go). First come those that
// carried on the network before, and the one the chain says itself; where that does
// not answer soon, or was stopped, others are asked beside it, out of the lists of
// package places. What carried is kept for the network, and so is which beginnings
// were stopped there; an endpoint whose tunnels are lost soon rests a while.
const (
	// warpName is what is kept of it goes under between runs.
	warpName = "warp"
	// warpNetworks is how many networks it is known of at a time, and warpKeeps
	// how many ways to each of WARP's tunnels are kept for one.
	warpNetworks = 16
	warpKeeps    = 8
	// warpStoppedFor is how long a beginning that was stopped comes after the
	// others.
	warpStoppedFor = 6 * time.Hour
	// warpTries is how many ways that connect a chain is built through in one
	// round, each stopped after its first packets, and warpBuilds how many in
	// all.
	warpTries, warpBuilds = 5, 12
	// warpAsks is how many endpoints a search asks in each way a flow may begin,
	// where there are not more ports.
	warpAsks = 48
	// An endpoint whose tunnel was lost within warpSoon, warpSoons times in a
	// row, rests for warpRests.
	warpSoon  = 5 * time.Minute
	warpSoons = 2
	warpRests = 5 * time.Minute
	// warpSearchTimeout bounds a search.
	warpSearchTimeout = 30 * time.Second
)

var (
	// warpHead is how long a way is waited for to answer before others are asked
	// beside it, and warpPatience how long where none can be; the latter too for
	// one that answered to go on. warpDevice is how long the API may take then.
	warpHead, warpPatience, warpDevice = 1500 * time.Millisecond, 4 * time.Second, 25 * time.Second
	// warpPlain is how long an endpoint is waited for to answer WireGuard's newer
	// form before it is asked in WireGuard's own beside it.
	warpPlain = 600 * time.Millisecond
	// warpWaits is how long a way that was stopped waits for the search that it
	// began before the next way is taken from what is known already; and
	// warpAlone how long one goes on finding nothing once another tunnel's found
	// something.
	warpWaits, warpAlone = 2 * time.Second, 3 * time.Second
)

// warpNets is what is known of the ways to WARP, by network.
type warpNets struct {
	mu     sync.Mutex
	user   places.Lists
	loaded bool
	nets   map[string]map[places.Kind]warpKept
	soon   map[string]warpSooner
	// api is how the registration API was last reached, by the network.
	api map[string]apiWent
}

// apiWent is in which form that was, and where.
type apiWent struct{ form, addr string }

// warpKept is what is known of the ways to one of WARP's tunnels on a network.
type warpKept struct {
	// Ways are those that carried, the last first (discover.WARP.Write).
	Ways []json.RawMessage `json:"ways,omitempty"`
	// Stopped is when a flow that began so (discover.Hello) was last stopped.
	Stopped map[string]time.Time `json:"stopped,omitempty"`
}

// warpSooner is how often in a row an endpoint's tunnel was lost soon, and until
// when it rests for it.
type warpSooner struct {
	times int
	rests time.Time
}

// ApplyWARP takes the user's lists of where WARP is looked for.
func (e *Engine) ApplyWARP(l places.Lists) {
	e.warp.mu.Lock()
	defer e.warp.mu.Unlock()
	e.warp.user = l
}

// WARPNow is what WARP is looked for with, and where each list comes from.
func (e *Engine) WARPNow() places.Now {
	e.warp.mu.Lock()
	defer e.warp.mu.Unlock()
	return places.On(e.warp.user)
}

// WARPClient returns what asks WARP's registration API, at the places there are, straight over
// the network. of are ways of the user's whose servers may say how the ways through a CDN
// begin there, for the API is behind that CDN.
func (e *Engine) WARPClient(of ...config.Chain) warp.Client {
	return warp.Client{Routes: e.WARPNow().API, Names: e.names, Forms: func() places.Forms { return e.apiForms(of) }}
}

// warpWays is what WARP's exits go by (transport.Env.WARP).
func (e *Engine) warpWays() transport.WARPWays {
	return transport.WARPWays{Lists: e.WARPNow().Lists, Forms: func() places.Forms { return e.apiForms(nil) }}
}

// apiForms are the forms in which the first message to WARP's registration API goes on the
// network the device is on, besides the two its client knows: those of the ways through a CDN,
// with the names a decoy shows there and what is known of them. What got the API through last
// there goes first, and where that is not known what got one of those through.
func (e *Engine) apiForms(of []config.Chain) places.Forms {
	ways, forms, _ := e.siteWays(of)
	out := places.Forms{First: ways.Known.Goes(), Went: func(form, addr string) {
		e.warp.mu.Lock()
		if e.warp.api == nil || len(e.warp.api) >= warpNetworks {
			e.warp.api = map[string]apiWent{}
		}
		had := e.warp.api[ways.Network]
		e.warp.api[ways.Network] = apiWent{form, addr}
		e.warp.mu.Unlock()
		if had != (apiWent{form, addr}) {
			e.log.Info("WARP's registration API was reached", "form", form)
		}
	}}
	e.warp.mu.Lock()
	if went, ok := e.warp.api[ways.Network]; ok {
		out.First, out.FirstAt = went.form, went.addr
	}
	e.warp.mu.Unlock()
	for _, form := range forms {
		if form == hellos.Whole || form == hellos.Pieces {
			continue
		}
		out.List = append(out.List, places.Form{Name: form, Dial: func(ctx context.Context, name, addr string) (net.Conn, error) {
			at, err := transport.ParseAddress(addr)
			if err != nil {
				return nil, err
			}
			return nsession.Site{Host: name, At: []transport.Address{at}, Form: form, Before13: true,
				Ways: func() transport.CDNWays { return ways }, Below: plainDialer{e}, Logger: e.log, Roots: pageRoots}.Dial(ctx)
		}, Stopped: func(conn net.Conn) {
			if shown := nsession.ShownOn(conn); shown != "" {
				ways.NameFailed(shown)
			}
		}})
	}
	return out
}

// plainDialer makes connections straight over the network (dialPlainly).
type plainDialer struct{ e *Engine }

func (d plainDialer) DialStream(ctx context.Context, at transport.Address) (net.Conn, error) {
	return d.e.dialPlainly(ctx, "tcp", at.String())
}

// warpOn is what is known of tunnel kind on network.
func (e *Engine) warpOn(network string, kind places.Kind) warpKept {
	n := &e.warp
	n.mu.Lock()
	defer n.mu.Unlock()
	n.load(e)
	k := n.nets[network][kind]
	return warpKept{Ways: slices.Clone(k.Ways), Stopped: cloneOf(k.Stopped)}
}

func cloneOf(m map[string]time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for k, v := range m {
		if time.Since(v) < warpStoppedFor {
			out[k] = v
		}
	}
	return out
}

func (n *warpNets) load(e *Engine) {
	if n.loaded {
		return
	}
	n.loaded = true
	if m, ok := e.cfg.Memory.(KeptMemory); ok {
		if raw := m.Kept(warpName); len(raw) > 0 && json.Unmarshal(raw, &n.nets) != nil {
			n.nets = nil
		}
	}
}

// warpNote changes what is known of tunnel kind on network, and keeps it: not of a
// network without a name, which the next such may not be.
func (e *Engine) warpNote(network string, kind places.Kind, change func(k *warpKept)) {
	n := &e.warp
	n.mu.Lock()
	defer n.mu.Unlock()
	n.load(e)
	if n.nets == nil || n.nets[network] == nil && len(n.nets) >= warpNetworks {
		n.nets = map[string]map[places.Kind]warpKept{}
	}
	if n.nets[network] == nil {
		n.nets[network] = map[places.Kind]warpKept{}
	}
	k := n.nets[network][kind]
	k.Stopped = cloneOf(k.Stopped)
	change(&k)
	n.nets[network][kind] = k
	m, ok := e.cfg.Memory.(KeptMemory)
	if !ok {
		return
	}
	named := map[string]map[places.Kind]warpKept{}
	for name, of := range n.nets {
		if name != "" {
			named[name] = of
		}
	}
	raw, err := json.Marshal(named)
	if err == nil {
		err = m.Keep(warpName, raw)
	}
	if err != nil {
		e.log.Debug("which ways to WARP carry on the network could not be kept", "err", err)
	}
}

// warpWorked notes that way carried: it is the first tried from now on.
func (e *Engine) warpWorked(network string, w discover.WARP, way discover.Way) {
	raw := w.Write(way)
	e.warpNote(network, w.Kind, func(k *warpKept) {
		delete(k.Stopped, way.Hello.String())
		k.Ways = slices.DeleteFunc(slices.Clone(k.Ways), func(old json.RawMessage) bool {
			before, err := w.Read(old)
			return err != nil || before.Endpoint == way.Endpoint
		})
		k.Ways = append([]json.RawMessage{raw}, k.Ways...)
		k.Ways = k.Ways[:min(len(k.Ways), warpKeeps)]
	})
}

// warpStopped notes that a flow that begins as hello was stopped after its first
// packets: the others come before it from now on.
func (e *Engine) warpStopped(network string, kind places.Kind, hello discover.Hello) {
	e.warpNote(network, kind, func(k *warpKept) { k.Stopped[hello.String()] = time.Now() })
}

func warpPlace(network string, kind places.Kind, at string) string {
	return network + "\x00" + string(kind) + "\x00" + at
}

// warpLost notes that a tunnel of kind to the endpoint at was lost on network,
// having lived so long, and reports whether the endpoint is to be left for now.
func (e *Engine) warpLost(network string, kind places.Kind, at netip.AddrPort, lived time.Duration) bool {
	n := &e.warp
	n.mu.Lock()
	defer n.mu.Unlock()
	key := warpPlace(network, kind, at.String())
	s := n.soon[key]
	switch {
	case time.Now().Before(s.rests):
		return true
	case lived >= warpSoon:
		delete(n.soon, key)
		return false
	}
	s.times++
	if s.times >= warpSoons {
		s = warpSooner{rests: time.Now().Add(warpRests)}
		e.log.Info("an endpoint of WARP's loses its tunnels soon after they are made: it rests", "over", over(kind), "endpoint", at.String(), "for", warpRests.String())
	}
	if n.soon == nil || len(n.soon) >= 256 {
		n.soon = map[string]warpSooner{}
	}
	n.soon[key] = s
	return !s.rests.IsZero()
}

// warpResting reports whether an endpoint rests.
func (e *Engine) warpResting(network string, kind places.Kind, at netip.AddrPort) bool {
	e.warp.mu.Lock()
	defer e.warp.mu.Unlock()
	return time.Now().Before(e.warp.soon[warpPlace(network, kind, at.String())].rests)
}

// warpTired reports whether so many endpoints of tunnel kind rest that it may be the
// tunnel the network does not let last, not they.
func (e *Engine) warpTired(network string, kind places.Kind) bool {
	n := &e.warp
	n.mu.Lock()
	defer n.mu.Unlock()
	resting := 0
	for at, s := range n.soon {
		if strings.HasPrefix(at, warpPlace(network, kind, "")) && time.Now().Before(s.rests) {
			resting++
		}
	}
	return resting >= warpSoons
}

// over is a tunnel of WARP's, for a log.
func over(k places.Kind) string {
	switch k {
	case places.HTTP3:
		return "MASQUE over HTTP/3"
	case places.HTTP2:
		return "MASQUE over HTTP/2"
	}
	return "WireGuard"
}

// noWARP is why a chain to WARP is not built: nothing answers.
type noWARP struct{ kind places.Kind }

func (n noWARP) Error() string {
	return "no WARP endpoint answers over " + over(n.kind) + " from here, in any way tried"
}

// errSilent is a way that did not answer.
var errSilent = errors.New("the endpoint does not answer")

// warpUse is a way to WARP that a chain is on.
type warpUse struct {
	network string
	w       discover.WARP
	way     discover.Way
}

// warpHunt goes from one way to WARP to the next for one chain, on one network, in
// one round of connecting.
type warpHunt struct {
	e       *Engine
	s       *session
	i       int // the chain's place
	chain   config.Chain
	w       discover.WARP
	network string
	now     places.Now
	key     string // of its searches
	// ahead is until when what is searched for other chains is searched for.
	ahead context.Context

	// ways are those known, the best first: those kept and the chain's own, asked
	// nothing yet, and before them those a search found; hellos how a flow may
	// begin, in the order they are tried in.
	ways   []discover.Way
	hellos []discover.Hello
	// tried are the ways a chain was built through, stopped how often a flow that
	// began so was stopped, bad how often one to an endpoint failed, and silent
	// those that did not answer, asked nothing before. moved is that the device was brought
	// back to this tunnel since: none of them could answer it before.
	tried   map[string]bool
	stopped map[string]int
	bad     map[netip.AddrPort]int
	silent  map[netip.AddrPort]bool
	moved   atomic.Bool
	// rec is the search under way, or made, till what it found is taken: one, for
	// which searched is set; beside are those made for other chains meanwhile.
	rec      *searched
	searched bool
	cancel   context.CancelFunc
	beside   []*searched
}

// hunt begins the search for a way for chain i, c as it is to be built, of session s.
func (e *Engine) hunt(ahead context.Context, s *session, i int, c config.Chain, w discover.WARP, network string) *warpHunt {
	h := &warpHunt{
		e: e, s: s, i: i, chain: c, w: w, network: network, now: e.WARPNow(), ahead: ahead,
		key:   s.held().ID + "\x00" + network + "\x00" + string(w.Kind) + " " + s.held().Chains[i].Digest(),
		tried: map[string]bool{}, stopped: map[string]int{}, bad: map[netip.AddrPort]int{}, silent: map[netip.AddrPort]bool{},
	}
	h.ways, h.hellos = e.warpKnown(network, w, h.now)
	if own := w.Way.Endpoint; !s.settings.Discovery.Enabled && !slices.ContainsFunc(h.ways, func(way discover.Way) bool { return way.Endpoint == own }) {
		// Nothing else is asked: what the chain names is all there is.
		h.ways = append(h.ways, discover.Way{Endpoint: own, Hello: h.hellos[0]})
	}
	return h
}

// warpKnown returns the ways of w that are known on network, the best first: those
// that carried there, and the chain's own endpoint, where it is among the places it
// is looked for in; and how a flow may begin, those that were stopped there lately
// after the others.
func (e *Engine) warpKnown(network string, w discover.WARP, now places.Now) ([]discover.Way, []discover.Hello) {
	kept := e.warpOn(network, w.Kind)
	hellos := w.Hellos(now.Names)
	slices.SortStableFunc(hellos, func(a, b discover.Hello) int {
		return kept.Stopped[a.String()].Compare(kept.Stopped[b.String()])
	})
	list := now.Of(w.Kind)
	mine := now.From[string(w.Kind)+".addresses"] == places.User || now.From[string(w.Kind)+".ports"] == places.User
	var ways []discover.Way
	for _, raw := range kept.Ways {
		way, err := w.Read(raw)
		// What the user set holds for what carried before they did, too.
		if err != nil || mine && !list.Has(way.Endpoint) || e.warpResting(network, w.Kind, way.Endpoint) ||
			!slices.ContainsFunc(hellos, way.Hello.Same) {
			continue
		}
		ways = append(ways, way)
	}
	if own := w.Way.Endpoint; (list.Has(own) || w.Own) && !e.warpResting(network, w.Kind, own) &&
		!slices.ContainsFunc(ways, func(way discover.Way) bool { return way.Endpoint == own }) {
		ways = append(ways, discover.Way{Endpoint: own, Hello: hellos[0]})
	}
	return ways, hellos
}

// warpReady is c, where it reaches WARP straight over the network, over the way that
// is tried first there; any other chain as it is.
func (e *Engine) warpReady(network string, c config.Chain) config.Chain {
	w, err := discover.WARPOf(c)
	if err != nil {
		return c
	}
	ways, hellos := e.warpKnown(network, w, e.WARPNow())
	if len(ways) == 0 {
		ways = []discover.Way{{Endpoint: w.Way.Endpoint, Hello: hellos[0]}}
	}
	if out, err := w.With(c, ways[0]); err == nil {
		return out
	}
	return c
}

func (h *warpHunt) log(level func(string, ...any), text string, way discover.Way, attrs ...any) {
	said := []any{"chain", h.i, "over", over(h.w.Kind), "endpoint", way.Endpoint.String()}
	if h.w.Kind == places.WireGuard {
		said = append(said, "form", warp.FormName(way.Form))
		way.Form = "" // it is said
	}
	level(text, append(append(said, "how", redact.Shown(way.Hello.String())), attrs...)...)
}

// asks returns the ways a search asks, in order: those known; one endpoint in each
// way a flow may begin, as it may be by that alone that a network stops it; and then
// each there is in each of them. Not the endpoint but, which answers and carries
// nothing: others are asked for, and it would be the first to answer.
func (h *warpHunt) asks(but netip.AddrPort) []discover.Way {
	list, own := h.now.Of(h.w.Kind), h.w.Way.Endpoint
	leave := func(at netip.AddrPort) bool { return at == but || h.e.warpResting(h.network, h.w.Kind, at) }
	endpoints := list.Endpoints(max(warpAsks, len(list.Ports)), sockmark.HasIPv6(h.ahead))
	endpoints = slices.DeleteFunc(endpoints, func(at netip.AddrPort) bool { return at == own || leave(at) })
	switch {
	case leave(own):
	case list.Has(own) || h.w.Own:
		endpoints = append([]netip.AddrPort{own}, endpoints...)
	default:
		// The API names endpoints now and then that are none of those that are
		// known to answer, and do not.
		endpoints = append(endpoints, own)
	}
	var out []discover.Way
	add := func(way discover.Way) {
		if !slices.ContainsFunc(out, func(o discover.Way) bool { return o.Endpoint == way.Endpoint && o.Same(way.Hello) }) {
			out = append(out, way)
		}
	}
	hellos := h.order()
	for _, way := range h.ways {
		if h.stopped[way.Hello.String()] == 0 && !leave(way.Endpoint) {
			add(way)
		}
	}
	for _, some := range [][]netip.AddrPort{endpoints[:min(1, len(endpoints))], endpoints} {
		for _, hello := range hellos {
			for _, at := range some {
				add(discover.Way{Endpoint: at, Hello: hello})
			}
		}
	}
	return out
}

// order is how a flow may begin, in the order it is tried in now: what was stopped
// in this round last.
func (h *warpHunt) order() []discover.Hello {
	out := slices.Clone(h.hellos)
	slices.SortStableFunc(out, func(a, b discover.Hello) int {
		return cmp.Compare(h.stopped[a.String()], h.stopped[b.String()])
	})
	return out
}

// search begins to ask others than the endpoint but (asks): once, and not where that
// came to nothing here a short while ago.
func (h *warpHunt) search(but netip.AddrPort) {
	if h.searched || !h.s.settings.Discovery.Enabled {
		return
	}
	h.searched = true
	rec, fresh := h.e.searches.begin(h.key, h.e.searchEvery)
	if !fresh {
		if over, ways := h.e.searches.over(rec); !over || ways > 0 {
			h.rec = rec
			return
		}
		h.e.log.Info("no way to WARP that carries was found here a short while ago: not looking again yet", "chain", h.i, "over", over(h.w.Kind), "again in", again(rec.at, h.e.searchEvery))
		return
	}
	h.rec = rec
	h.e.log.Info("WARP does not answer, or not for long, as it was reached: looking for another way", "chain", h.i, "over", over(h.w.Kind))
	ctx, cancel := context.WithCancel(h.ahead)
	h.cancel = cancel
	h.run(ctx, rec, but)
	if h.w.Kind == places.WireGuard {
		return
	}
	// No device is needed to ask an endpoint over MASQUE: the profile's other
	// chains over it are searched for at the same time, ahead of their turn.
	for j, c := range h.s.held().Chains {
		w, err := discover.WARPOf(c)
		if j == h.i || c.Off || err != nil || w.Kind == places.WireGuard {
			continue
		}
		o := h.e.hunt(h.ahead, h.s, j, discover.WithMASQUEPins(c, h.e.recallPins(h.s.held().ID)), w, h.network)
		if rec, fresh := h.e.searches.begin(o.key, h.e.searchEvery); fresh {
			h.e.log.Info("looking at the same time for a way for the chain that comes later", "chain", j, "over", over(w.Kind))
			o.w, _ = discover.WARPOf(o.chain)
			o.run(h.ahead, rec, netip.AddrPort{})
			h.beside = append(h.beside, rec)
		}
	}
}

// run makes the search rec of h until ctx is done.
func (h *warpHunt) run(ctx context.Context, rec *searched, but netip.AddrPort) {
	asks := h.asks(but)
	h.s.work.Go(func() {
		sctx, cancel := context.WithTimeout(ctx, h.e.warpSearchTimeout)
		defer cancel()
		moved := false
		if h.w.Kind == places.WireGuard {
			var err error
			if moved, err = h.w.ToWireGuard(sctx, h.e.WARPClient()); err != nil && ctx.Err() == nil {
				// A device on MASQUE would answer no WireGuard handshake: what
				// the search finds then says nothing of WireGuard.
				h.e.log.Info("the API could not be asked whether the device is on WireGuard", "chain", h.i, "err", err)
			} else if moved {
				h.e.log.Info("the device was on MASQUE and was brought back to WireGuard", "chain", h.i)
				h.moved.Store(true)
			}
		}
		timeout := warpPatience
		if h.w.Kind == places.WireGuard {
			timeout /= 2
		}
		found := h.w.Search(sctx, asks, timeout)
		if h.w.Kind == places.WireGuard && len(found) > 0 {
			// The tunnel's handshake comes next, and an endpoint takes no two of a device right
			// after each other.
			time.Sleep(warp.ProbeInterval)
		}
		if ctx.Err() != nil {
			h.e.searches.abandon(h.key, rec)
			return
		}
		h.rank(found)
		h.e.searches.end(rec, found)
		if len(found) > 0 {
			h.log(h.e.log.Info, "found ways to WARP", found[0], "answered", len(found), "asked", len(asks), "rtt", found[0].RTT.Round(time.Millisecond).String())
			return
		}
		h.e.log.Warn("no WARP endpoint answered, in any way tried: it may be blocked here", "chain", h.i, "over", over(h.w.Kind), "asked", len(asks))
		if moved {
			h.backToMASQUE(ctx)
		}
	})
}

// rank sorts ways that answered, the best first: those that carried here before, then
// by how they begin, then the soonest; the one to an endpoint that is among none of
// the places WARP is looked for in last.
func (h *warpHunt) rank(ways []discover.Way) {
	list := h.now.Of(h.w.Kind)
	place := func(way discover.Way) (int, int) {
		known := slices.IndexFunc(h.ways, func(k discover.Way) bool { return k.Endpoint == way.Endpoint && k.Same(way.Hello) })
		if known < 0 {
			known = len(h.ways)
			if !list.Has(way.Endpoint) {
				known++
			}
		}
		return known, slices.IndexFunc(h.hellos, way.Hello.Same)
	}
	slices.SortStableFunc(ways, func(a, b discover.Way) int {
		ka, ha := place(a)
		kb, hb := place(b)
		return cmp.Or(cmp.Compare(ka, kb), cmp.Compare(ha, hb), cmp.Compare(a.RTT, b.RTT))
	})
}

// backToMASQUE puts the device, moved to WireGuard for a search that found nothing,
// back on the MASQUE key of the profile's chain over MASQUE, if it has one for the
// same device: so that the chain over MASQUE need not ask the API for it, where the
// API may not be reached.
func (h *warpHunt) backToMASQUE(ctx context.Context) {
	for _, c := range h.s.held().Chains {
		back, err := h.w.BackToMASQUE(ctx, h.e.WARPClient(), c)
		if errors.Is(err, discover.ErrNotTheDevice) {
			continue
		}
		if err != nil {
			h.e.log.Info("the device could not be put back on MASQUE", "chain", h.i, "err", err)
		} else if back {
			h.e.log.Info("the device was put back on MASQUE", "chain", h.i)
		}
		return
	}
}

// enough reports whether the search under way is not to be waited for any longer: it
// has found nothing for a while, and one that is made for another chain has.
func (h *warpHunt) enough() bool {
	return h.rec != nil && time.Since(h.rec.at) >= warpAlone && slices.ContainsFunc(h.beside, func(o *searched) bool {
		_, ways := h.e.searches.over(o)
		return ways > 0
	})
}

// look waits up to most, or with no end where that is 0, for the search under way to
// end, and takes what it found; and calls it off once it is enough.
func (h *warpHunt) look(ctx context.Context, most time.Duration) {
	if h.rec == nil {
		return
	}
	end := time.After(most)
	if most == 0 {
		end = nil
	}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if over, _ := h.e.searches.over(h.rec); over {
			found := h.e.searches.take(h.rec)
			h.rec = nil
			h.ways = append(slices.Clone(found), h.ways...)
			if h.moved.Swap(false) {
				clear(h.tried)
				clear(h.silent)
				clear(h.bad)
			}
			if len(found) > 0 {
				h.tell()
			}
			return
		}
		select {
		case <-tick.C:
			if h.enough() {
				h.e.log.Info("nothing answers so far, and WARP does in the way that comes next: that is taken", "chain", h.i, "over", over(h.w.Kind))
				h.stop()
				return
			}
		case <-end:
			return
		case <-ctx.Done():
			return
		}
	}
}

// stop calls the search off that h began, if it is under way.
func (h *warpHunt) stop() {
	if h.cancel != nil {
		h.cancel()
	}
	h.rec, h.cancel = nil, nil
}

func wayKey(at netip.AddrPort, hello discover.Hello) string {
	return at.String() + " " + hello.String()
}

// stops is how often a flow that begins as hello is stopped before the others come
// before it: over HTTP/2 the network stops it by the name it shows; over UDP the
// endpoint may have been why, once.
func (h *warpHunt) stops() int {
	if h.w.Kind == places.HTTP2 {
		return 1
	}
	return 2
}

// next returns the way to be tried now, ok false when none is left: of those known,
// the first that was not tried, begins in no way that was stopped, and is to no
// endpoint that failed; else an endpoint that is known, in the next way a flow may
// begin. Where neither is left, what a search finds is waited for.
func (h *warpHunt) next(ctx context.Context) (discover.Way, bool) {
	pick := func() (discover.Way, bool) {
		for _, way := range h.ways {
			if !h.tried[wayKey(way.Endpoint, way.Hello)] && h.stopped[way.Hello.String()] < h.stops() && h.bad[way.Endpoint] == 0 {
				return way, true
			}
		}
		for _, hello := range h.order() {
			if h.stopped[hello.String()] >= h.stops() {
				break // and all that come after
			}
			for most := range warpTries {
				for _, way := range h.ways {
					if h.bad[way.Endpoint] <= most && !h.silent[way.Endpoint] && !h.tried[wayKey(way.Endpoint, hello)] {
						return discover.Way{Endpoint: way.Endpoint, Hello: hello}, true
					}
				}
			}
		}
		return discover.Way{}, false
	}
	if len(h.tried) > 0 {
		h.look(ctx, warpWaits)
	}
	way, ok := pick()
	if !ok {
		h.search(netip.AddrPort{})
		h.look(ctx, 0)
		way, ok = pick()
	}
	if ok && ctx.Err() == nil {
		h.tried[wayKey(way.Endpoint, way.Hello)] = true
		return way, true
	}
	return discover.Way{}, false
}

// plain asks the endpoint of way, whose messages go in WireGuard's newer form and are
// not answered, in WireGuard's own, as a call begins; what it returns brings the way to
// it in that once it answers.
func (h *warpHunt) plain(ctx context.Context, way discover.Way) <-chan discover.Way {
	out := make(chan discover.Way, 1)
	o := discover.Way{Endpoint: way.Endpoint, Hello: discover.Hello{Noise: warp.CallNoise, Form: warp.FormPlain}}
	if !slices.ContainsFunc(h.hellos, o.Same) || h.tried[wayKey(o.Endpoint, o.Hello)] {
		return out
	}
	h.s.work.Go(func() {
		var err error
		if o.RTT, err = h.w.Probe(ctx, o, warpPatience); err == nil {
			// An endpoint takes no two handshakes of a device right after each other.
			time.Sleep(warp.ProbeInterval - o.RTT)
			out <- o
		}
	})
	return out
}

// build builds the chain through way. Where that does not answer soon, others are
// asked beside it, and it is given up once one of those answers (errSilent); and
// where it answered, and then went no further, the network stopped it
// (errChoked). steps are those it got through.
func (h *warpHunt) build(ctx context.Context, way discover.Way, env transport.Env) (ch *chain.Chain, steps *phase.Phases, err error) {
	c, err := h.w.With(h.chain, way)
	if err != nil {
		return nil, phase.New(), err
	}
	if h.w.Kind == places.WireGuard && h.s.settings.Discovery.Enabled {
		// Where no handshake comes, the search brings the device to WireGuard.
		c = discover.WithoutDevice(c)
	}
	ctx, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()
	ctx, steps = phase.Branch(ctx)
	type built struct {
		ch  *chain.Chain
		err error
	}
	done := make(chan built, 1)
	go func() {
		ch, err := chain.Build(ctx, h.e.cfg.Registry, env, c)
		done <- built{ch, err}
	}()
	giveUp := func(why error) (*chain.Chain, *phase.Phases, error) {
		cancel()
		h.e.shut((<-done).ch)
		return nil, steps, why
	}
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	var plain <-chan discover.Way
	for {
		select {
		case b := <-done:
			if b.err == nil {
				steps.Mark(phase.Up)
			}
			return b.ch, steps, b.err
		case o := <-plain:
			if steps.Done(phase.Answer) {
				continue // both are
			}
			h.log(h.e.log.Info, "WARP answers in WireGuard's own form, and not in its newer one", o)
			h.ways = append([]discover.Way{o}, h.ways...)
			return giveUp(errSilent)
		case <-tick.C:
		}
		took := steps.Took()
		if steps.Done(phase.Answer) {
			last := 0
			for _, at := range steps.Milliseconds() {
				last = max(last, at)
			}
			most := warpPatience
			if steps.Done(phase.Device) {
				most = warpDevice
			}
			if took-time.Duration(last)*time.Millisecond >= most {
				return giveUp(errChoked)
			}
			continue
		}
		if plain == nil && way.Form == warp.FormTagged && took >= warpPlain {
			plain = h.plain(ctx, way)
		}
		if took >= warpHead {
			h.search(netip.AddrPort{})
		}
		if h.rec == nil {
			if took >= warpPatience {
				return giveUp(errSilent)
			}
		} else if over, ways := h.e.searches.over(h.rec); over && (ways > 0 || took >= warpPatience) || h.enough() {
			return giveUp(errSilent)
		}
	}
}

// fared notes how way fared, with err: nil where it carried.
func (h *warpHunt) fared(way discover.Way, steps *phase.Phases, err error, attrs ...any) {
	hello := way.Hello.String()
	switch {
	case err == nil:
		h.e.searches.forget(h.key)
		h.e.warpWorked(h.network, h.w, way)
		h.tell()
		h.log(h.e.log.Info, "WARP is reached", way, append([]any{"steps", steps.String()}, attrs...)...)
		return
	case errors.Is(err, errChoked), h.w.Kind == places.HTTP2 && why(err) == "reset" && !steps.Done(phase.Answer):
		// Stopped after its first packets; or as it began, by the name.
		h.stopped[hello]++
		h.log(h.e.log.Info, "the network stopped a way to WARP", way, append([]any{"steps", steps.String()}, attrs...)...)
	case errors.Is(err, errSilent):
		h.log(h.e.log.Debug, "a way to WARP did not answer", way)
		h.silent[way.Endpoint] = true
		return
	default:
		h.log(h.e.log.Debug, "a way to WARP did not connect", way, "steps", steps.String(), "err", err)
	}
	h.bad[way.Endpoint]++
}

// tell keeps for the network in which ways flows were stopped there: once something
// answered on it, as a line that stalls stops them all.
func (h *warpHunt) tell() {
	for _, hello := range h.hellos {
		if h.stopped[hello.String()] >= h.stops() {
			h.e.warpStopped(h.network, h.w.Kind, hello)
		}
	}
}

// connectWARP builds chain i of s, c as it is to be built, which reaches WARP
// straight over the network, through one way after another, until one carries more
// than its first packets. up is called each time one connected.
func (e *Engine) connectWARP(ctx, ahead context.Context, s *session, i int, c config.Chain, w discover.WARP, network string, up func()) (*chain.Chain, *phase.Phases, proof, error) {
	h := e.hunt(ahead, s, i, c, w, network)
	defer h.stop()
	// A search made ahead of the chain's turn has asked those that are known, too.
	if rec := e.searches.made(h.key, e.searchEvery); rec != nil {
		if over, ways := e.searches.over(rec); !over || ways > 0 {
			h.rec = rec
			h.look(ctx, 0)
		}
	}
	steps, tries := phase.New(), 0
	last := error(noWARP{w.Kind})
	for range warpBuilds {
		way, ok := h.next(ctx)
		if !ok {
			break
		}
		env, taken := e.envWARP(e.envFor(s, s.settings, s.held().Chains[i], false), warpUse{network, w, way})
		var ch *chain.Chain
		var err error
		if ch, steps, err = h.build(ctx, way, env); err != nil {
			if ctx.Err() != nil {
				return nil, steps, proof{}, ctx.Err()
			}
			h.fared(way, steps, err)
			if steps.Done(phase.Device) {
				if !errors.Is(err, masque.ErrUntrusted) {
					// It is the device that was turned down, and the API that
					// did not help: the same everywhere.
					return nil, steps, proof{}, err
				}
				// The API could not be asked whether a key is one of WARP's: it
				// is not asked again of the next.
				h.chain = discover.WithoutDevice(h.chain)
			}
			if !errors.Is(err, errSilent) {
				last = err
			}
			continue
		}
		up()
		did, err := e.probeAndProve(ctx, ch, s.settings.Health.Targets, func() { h.search(way.Endpoint) })
		if ctx.Err() != nil {
			e.shut(ch)
			return nil, steps, did, ctx.Err()
		}
		h.fared(way, steps, err, did.attrs()...)
		if err == nil {
			taken()
			e.mu.Lock()
			if s.warps == nil {
				s.warps = map[int]warpUse{}
			}
			s.warps[i] = warpUse{network, w, way}
			e.mu.Unlock()
			return ch, steps, did, nil
		}
		e.shut(ch)
		last = err
		if errors.Is(err, errChoked) {
			// The tunnel is no good any more: unlike a way of a server's, it is
			// not taken all the same, to be made again each time.
			last = fmt.Errorf("the network stopped every way to WARP over %s after its first packets", over(w.Kind))
			if tries++; tries == warpTries {
				break
			}
		}
	}
	return nil, steps, proof{}, last
}

// envWARP is env for a chain on the way u, and what is to be called once the way is
// taken: from then on a tunnel lost there counts.
func (e *Engine) envWARP(env transport.Env, u warpUse) (transport.Env, func()) {
	taken := new(atomic.Bool)
	env.WARP = func() transport.WARPWays {
		w := e.warpWays()
		w.Lost = func(lived time.Duration) bool {
			return taken.Load() && e.warpLost(u.network, u.w.Kind, u.way.Endpoint, lived)
		}
		return w
	}
	return env, func() { taken.Store(true) }
}

// describe writes a way for a person: where, and how.
func describe(way discover.Way) string { return fmt.Sprintf("%s, %s", way.Endpoint, way.Hello) }
