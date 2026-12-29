// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/redact"
)

const (
	// roadFor is how long the distance to a server stands, and failedFor a
	// name that failed for one.
	roadFor   = 6 * time.Hour
	failedFor = 6 * time.Hour
	// A decoy goes through lessFirst routers fewer than there are to the
	// server; through one fewer each time it was found to have arrived, to
	// lessMost. To a server nearer than nearest none goes: what a filter
	// would see of it is not known to be before the server.
	lessFirst = 2
	lessMost  = 8
	nearest   = 4
	// After silentMost decoys in a row that nothing answered the next go through
	// lessLeast routers fewer, as the filter may be near the server and have seen
	// none of them; after as many more no decoy goes on the network for restsFor.
	silentMost = 2
	lessLeast  = 1
	restsFor   = 6 * time.Hour
	// stopsFor is how long a network that stopped a connection by its name is
	// one that does so: it is seen again as long as it does.
	stopsFor = 7 * 24 * time.Hour
	// likeMost is with how many distances known a server's is compared before it is
	// measured in full.
	likeMost = 2
	// keptRoads and keptNames are the most kept of each.
	keptRoads = 32
	keptNames = 64
)

// AnswersWithin is how long a server's answer to a ClientHello behind a decoy
// is waited for.
const AnswersWithin = 3 * time.Second

// Known is what was learned on one network: which names a filter there lets
// through, as decoys, how far servers are, and whether it is one that stops
// connections by their names at all. It is of the ways through a CDN; Straight has
// that of the ways straight to a server, which know the names together with them. A
// nil Known has learned nothing, and learns nothing.
type Known struct {
	log      *slog.Logger
	keep     func()
	names    *names
	straight *Known

	// full has something in it while a distance is measured in full on the network,
	// to whichever server: one at a time.
	full chan struct{}

	mu       sync.Mutex
	kept     Kept           // but for Names and Straight
	silent   map[string]int // by Road: in a row, since one was answered or it was measured
	anew     map[string]int // how often it was for that, since one was answered
	counting map[string]chan struct{}
	// arrives is the Road for which the network rests, where that is for the decoys
	// that arrived there.
	arrives string
}

// names is how the names that decoys show fared on a network.
type names struct {
	mu sync.Mutex
	of map[string]Fared
}

// Kept is what is kept of it between runs.
type Kept struct {
	Names map[string]Fared `json:"names,omitempty"`
	// Roads are by the network of the server's address, a /24 or a /48.
	Roads map[string]Road `json:"roads,omitempty"`
	// Stopped is when a connection that showed the name it was for was last
	// reset, or carried only its first packets.
	Stopped time.Time `json:"stopped,omitzero"`
	// Rests is until when no decoy goes.
	Rests time.Time `json:"rests,omitzero"`
	// Form is how the first message went (package hellos) on the connection that
	// got through last while the network was one that stops them.
	Form string `json:"form,omitempty"`
	// Straight is that of the ways straight to a server, without Names.
	Straight *Kept `json:"straight,omitempty"`
}

// Fared is when a name last got a connection through, and when one with it
// was reset, or carried only its first packets.
type Fared struct {
	Worked time.Time `json:"worked,omitzero"`
	Failed time.Time `json:"failed,omitzero"`
}

// Road is how many routers there are to a server, when that was measured, and
// how many fewer a decoy to it goes through.
type Road struct {
	Far int `json:"far"`
	// At is zero where it is to be measured anew.
	At   time.Time `json:"at"`
	Less int       `json:"less"`
	// Went is when the server last answered behind a decoy.
	Went time.Time `json:"went,omitzero"`
	// Rests is until when no decoy goes there, where they arrive however far they
	// go, and do not elsewhere on the network.
	Rests time.Time `json:"rests,omitzero"`
}

// NewKnown is what was kept of a network. keep, if not nil, is called each time
// something was learned.
func NewKnown(kept Kept, log *slog.Logger, keep func()) *Known {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	all := &names{of: maps.Clone(kept.Names)}
	if all.of == nil {
		all.of = map[string]Fared{}
	}
	var straight Kept
	if kept.Straight != nil {
		straight = *kept.Straight
	}
	full := make(chan struct{}, 1)
	k := newKnown(kept, all, full, log, keep)
	k.straight = newKnown(straight, all, full, log, keep)
	return k
}

func newKnown(kept Kept, all *names, full chan struct{}, log *slog.Logger, keep func()) *Known {
	kept.Names, kept.Straight, kept.Roads = nil, nil, maps.Clone(kept.Roads)
	if kept.Roads == nil {
		kept.Roads = map[string]Road{}
	}
	for r, road := range kept.Roads {
		// That a server is too near for a decoy stands for one run alone. It takes one
		// measuring to know again, and from v0.100.0 to v0.105.0 every server was found to be
		// a router away: a phone would have sent none for as long as that stood.
		near := road.Far < nearest && road.Rests.IsZero()
		if near || road.Less < lessLeast || road.Less > lessMost {
			delete(kept.Roads, r)
		}
	}
	return &Known{log: log, keep: keep, names: all, full: full, kept: kept, silent: map[string]int{}, anew: map[string]int{}, counting: map[string]chan struct{}{}}
}

// Straight is what was learned there of the ways straight to a server: another
// place, by another road, whose own name is stopped or not whatever becomes of the
// CDN's.
func (k *Known) Straight() *Known {
	if k == nil {
		return nil
	}
	return k.straight
}

// Kept is what is to be kept of k, without what stands no more.
func (k *Known) Kept() Kept {
	k.mu.Lock()
	out, now := k.kept, time.Now()
	out.Roads = maps.Clone(k.kept.Roads)
	k.mu.Unlock()
	maps.DeleteFunc(out.Roads, func(_ string, r Road) bool { return now.Sub(r.At) >= roadFor && !now.Before(r.Rests) })
	if k.straight == nil {
		return out
	}
	if straight := k.straight.Kept(); !straight.Empty() {
		out.Straight = &straight
	}
	k.names.mu.Lock()
	defer k.names.mu.Unlock()
	out.Names = maps.Clone(k.names.of)
	return out
}

// Empty reports whether nothing is known.
func (k Kept) Empty() bool {
	return len(k.Names) == 0 && len(k.Roads) == 0 && k.Stopped.IsZero() && k.Rests.IsZero() && (k.Straight == nil || k.Straight.Empty())
}

func (k *Known) keepLocked() {
	if k.keep != nil {
		go k.keep()
	}
}

// Order is names in the order they are to be tried: the one that worked last
// first, then those that have not failed lately, as they come, then the others,
// the one that failed the longest ago first.
func (k *Known) Order(names []string) []string {
	out := slices.Clone(names)
	if k == nil {
		return out
	}
	k.names.mu.Lock()
	defer k.names.mu.Unlock()
	now := time.Now()
	place := func(n string) (int, int64) {
		switch f := k.names.of[n]; {
		case f.Worked.After(f.Failed):
			return 0, -f.Worked.UnixNano()
		case f.Failed.IsZero() || now.Sub(f.Failed) >= failedFor:
			return 1, 0
		default:
			return 2, f.Failed.UnixNano()
		}
	}
	slices.SortStableFunc(out, func(a, b string) int {
		pa, ta := place(a)
		pb, tb := place(b)
		return cmp.Or(cmp.Compare(pa, pb), cmp.Compare(ta, tb))
	})
	return out
}

// Worked notes that a connection with name for its decoy carried more than its
// first packets.
func (k *Known) Worked(name string) { k.fared(name, true) }

// Failed notes that one was reset, or carried only its first packets: another
// name is tried first from now on.
func (k *Known) Failed(name string) { k.fared(name, false) }

func (k *Known) fared(name string, worked bool) {
	if k == nil || name == "" {
		return
	}
	k.names.mu.Lock()
	f, now := k.names.of[name], time.Now()
	did := f.Worked.After(f.Failed)
	if worked {
		f.Worked = now
	} else {
		f.Failed = now
	}
	if len(k.names.of) >= keptNames {
		clear(k.names.of)
	}
	k.names.of[name] = f
	k.names.mu.Unlock()
	if did != worked || !worked {
		k.log.Info("a name in a decoy on this network", "name", redact.Shown(name), "gets through", worked)
	}
	k.keepLocked()
}

// Stopped notes that a connection that showed its own name was reset, or
// carried only its first packets: the network stops them by their names.
func (k *Known) Stopped() {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if time.Since(k.kept.Stopped) >= stopsFor {
		k.log.Info("the network stopped a connection that showed its name: other forms are tried for the first message")
	}
	k.kept.Stopped = time.Now()
	k.keepLocked()
}

// Stops reports whether the network was seen lately to stop connections by
// their names.
func (k *Known) Stops() bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return !k.kept.Stopped.IsZero() && time.Since(k.kept.Stopped) < stopsFor
}

// Went notes that a connection got through whose first message went in form, where
// the network is one that stops them by their names.
func (k *Known) Went(form string) {
	if !k.Stops() {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.kept.Form != form {
		k.kept.Form = form
		k.keepLocked()
	}
}

// Goes is the form that got through last there; "" where none is known to.
func (k *Known) Goes() string {
	if !k.Stops() {
		return ""
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.kept.Form
}

// Left reports whether one of names has not failed lately.
func (k *Known) Left(names []string) bool {
	if k == nil {
		return len(names) > 0
	}
	k.names.mu.Lock()
	defer k.names.mu.Unlock()
	return slices.ContainsFunc(names, func(n string) bool {
		f := k.names.of[n]
		return f.Failed.IsZero() || f.Worked.After(f.Failed) || time.Since(f.Failed) >= failedFor
	})
}

// Rests reports whether no decoy goes on the network there, those sent not having
// been answered, or having arrived.
func (k *Known) Rests() bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return time.Now().Before(k.kept.Rests)
}

// roadOf names the network addr is in.
func roadOf(addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	p, _ := addr.Prefix(bits)
	return p.String()
}

// errNear and errRests are why a decoy does not go.
var (
	errNear  = errors.New("the server is too near for a decoy")
	errRests = errors.New("decoys do not get through on this network")
)

// ErrArrives is why none goes to one address, where they do to others on the
// network: it is to be left, and not asked for the server by its name.
var ErrArrives = errors.New("decoys arrive at this address, however few routers they go through")

// TTL is through how many routers a decoy to addr is to go: as was measured
// within roadFor, or is now, dialling with d. trip is how long a round trip to addr
// takes, 0 if that is not known.
func (k *Known) TTL(ctx context.Context, d *net.Dialer, addr netip.AddrPort, trip time.Duration) (int, error) {
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	network := "tcp6"
	if addr.Addr().Is4() {
		network = "tcp4"
	}
	return k.ttl(ctx, reachOf(d, network, addr.String()), addr.Addr(), trip)
}

// ttl is TTL, by what dial makes.
func (k *Known) ttl(ctx context.Context, dial reach, addr netip.Addr, trip time.Duration) (int, error) {
	if k == nil {
		k = NewKnown(Kept{}, nil, nil)
	}
	at := roadOf(addr)
	for {
		k.mu.Lock()
		if r, ok, err := k.roadLocked(at); ok || err != nil {
			k.mu.Unlock()
			if err != nil {
				return 0, err
			}
			return r.ttl()
		}
		busy := k.counting[at]
		if busy == nil {
			break
		}
		k.mu.Unlock()
		select {
		case <-busy:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	done := make(chan struct{})
	k.counting[at] = done
	k.mu.Unlock()
	r, err := k.measure(ctx, dial, at, trip)
	k.mu.Lock()
	delete(k.counting, at)
	close(done)
	k.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return r.ttl()
}

// roadLocked is what is known of the road at, if anything that stands is; or why no
// decoy is to go there.
func (k *Known) roadLocked(at string) (Road, bool, error) {
	now, r := time.Now(), k.kept.Roads[at]
	switch {
	case now.Before(k.kept.Rests):
		return r, false, errRests
	case now.Before(r.Rests):
		return r, false, ErrArrives
	}
	return r, now.Sub(r.At) < roadFor, nil
}

// measure measures the road at. A server is mostly as far as others are on the
// network, which three connections show (asFar); only where it is not, or none is
// known, is it measured in full, one at a time on the network: the others wait for
// what comes of it, and see whether theirs are as far.
func (k *Known) measure(ctx context.Context, dial reach, at string, trip time.Duration) (Road, error) {
	var not []int // how far it is not
	for ctx.Err() == nil {
		if like, ok := k.like(at, not); ok {
			ttl, _ := like.ttl()
			if dial.asFar(ctx, trip, like.Far, ttl) {
				return k.measured(at, like.Far, like.Less, true), nil
			}
			not = append(not, like.Far)
		}
		select {
		case k.full <- struct{}{}:
		case <-ctx.Done():
			return Road{}, ctx.Err()
		}
		if _, ok := k.like(at, not); ok {
			<-k.full
			continue
		}
		far, err := dial.distance(ctx, trip)
		<-k.full
		if err != nil {
			return Road{}, err
		}
		return k.measured(at, far, lessFirst, false), nil
	}
	return Road{}, ctx.Err()
}

// like is what the road at is if the server is as far as most are that were
// measured on the network, over the same kind of address: of two distances as many
// have, the one measured last; and none of those in not. ok is false where none is
// known, or likeMost were not as far, and where the road itself is to be measured
// anew.
func (k *Known) like(at string, not []int) (r Road, ok bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	own, had := k.kept.Roads[at]
	if had && own.At.IsZero() || len(not) >= likeMost {
		return Road{}, false
	}
	many := map[int]int{}
	last := map[int]Road{}
	for other, o := range k.kept.Roads {
		_, near := o.ttl()
		if other == at || near != nil || slices.Contains(not, o.Far) || time.Since(o.At) >= roadFor || time.Now().Before(o.Rests) || strings.Contains(other, ":") != strings.Contains(at, ":") {
			continue
		}
		many[o.Far]++
		if cmp.Or(o.Went.Compare(last[o.Far].Went), o.At.Compare(last[o.Far].At)) > 0 {
			last[o.Far] = o
		}
	}
	for far, o := range last {
		if n := cmp.Compare(many[far], many[r.Far]); n > 0 || n == 0 && o.At.After(r.At) {
			r = o
		}
	}
	if r.Went.IsZero() {
		// One nearer to the server is of use only where it was seen to be.
		r.Less = max(r.Less, lessFirst)
	}
	if had {
		r.Less = own.Less
	}
	_, err := r.ttl()
	return r, err == nil
}

// measured notes how far the server at the end of the road at is; less is how many
// routers fewer a decoy goes through, where that is not known of the road. others
// says that it is as far as they are.
func (k *Known) measured(at string, far, less int, others bool) Road {
	k.mu.Lock()
	defer k.mu.Unlock()
	r, had := k.kept.Roads[at]
	if !had {
		r.Less = less
		if len(k.kept.Roads) >= keptRoads {
			first := ""
			for other, o := range k.kept.Roads {
				if first == "" || o.At.Before(k.kept.Roads[first].At) {
					first = other
				}
			}
			delete(k.kept.Roads, first)
		}
	}
	r.Far, r.At = far, time.Now()
	k.kept.Roads[at] = r
	k.log.Debug("how far the server is was measured, for a decoy", "routers", far, "fewer", r.Less, "as others", others)
	k.keepLocked()
	return r
}

func (r Road) ttl() (int, error) {
	if r.Far < nearest || r.Far <= r.Less {
		return 0, fmt.Errorf("%w: %d routers", errNear, r.Far)
	}
	return r.Far - r.Less, nil
}

// Arrived notes that a decoy to addr arrived: the next goes through one router
// fewer, and how far it is there is measured anew. Where as few as can be were too
// many none goes there any more, if one to another address was answered; and if none
// was, none on the network.
func (k *Known) Arrived(addr netip.Addr) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	at := roadOf(addr)
	r, ok := k.kept.Roads[at]
	if !ok {
		return
	}
	r.Less, r.At, r.Went = r.Less+1, time.Time{}, time.Time{}
	if r.Less <= lessMost && r.Less < r.Far {
		k.kept.Roads[at] = r
		k.log.Debug("a decoy arrived at the server: the next goes through one router fewer, and how far it is is measured anew", "routers", r.Far, "fewer", r.Less)
		k.keepLocked()
		return
	}
	delete(k.kept.Roads, at)
	for _, o := range k.kept.Roads {
		if time.Since(o.Went) < roadFor {
			k.restThereLocked(at)
			return
		}
	}
	k.restLocked("they arrive, however few routers they go through")
	k.arrives = at
}

// Answered notes that the server at addr answered what came behind a decoy, or
// that nothing came in time.
func (k *Known) Answered(addr netip.Addr, answered bool) {
	if k == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	at := roadOf(addr)
	r, ok := k.kept.Roads[at]
	if answered {
		delete(k.silent, at)
		delete(k.anew, at)
		if ok {
			r.Went = time.Now()
			k.kept.Roads[at] = r
			k.keepLocked()
		}
		if k.arrives != "" && k.arrives != at {
			// It was that address alone where they arrive.
			k.kept.Rests = time.Time{}
			k.restThereLocked(k.arrives)
		}
		return
	}
	if k.silent[at]++; k.silent[at] < silentMost {
		return
	}
	delete(k.silent, at)
	if k.anew[at]++; k.anew[at] > 1 {
		delete(k.anew, at)
		delete(k.kept.Roads, at)
		k.restLocked("nothing answers behind them")
		return
	}
	if ok {
		r.Less, r.At, r.Went = lessLeast, time.Time{}, time.Time{}
		k.kept.Roads[at] = r
		k.log.Debug("nothing answers behind decoys to the server: the next goes nearer to it, and how far it is is measured anew", "routers", r.Far, "fewer", r.Less)
		k.keepLocked()
	}
}

// restThereLocked has no decoy go to the servers at the end of the road at for a
// while.
func (k *Known) restThereLocked(at string) {
	now := time.Now()
	k.kept.Roads[at] = Road{At: now, Less: lessFirst, Rests: now.Add(restsFor)}
	k.arrives = ""
	k.log.Info("no decoy goes to one address for a while: they arrive there, and not elsewhere on this network")
	k.keepLocked()
}

func (k *Known) restLocked(why string) {
	k.kept.Rests, k.arrives = time.Now().Add(restsFor), ""
	k.log.Info("no decoy goes on this network for a while", "why", why)
	k.keepLocked()
}
