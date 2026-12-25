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
	// After silentMost decoys in a row that nothing answered the distance is
	// measured anew; after as many more no decoy goes on the network for
	// restsFor.
	silentMost = 2
	restsFor   = 6 * time.Hour
	// stopsFor is how long a network that stopped a connection by its name is
	// one that does so: it is seen again as long as it does.
	stopsFor = 7 * 24 * time.Hour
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

	mu       sync.Mutex
	kept     Kept           // but for Names and Straight
	silent   map[string]int // by Road: in a row, since one was answered or it was measured
	measured map[string]int // how often it was for that, since one was answered
	counting map[string]chan struct{}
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
	Far  int       `json:"far"`
	At   time.Time `json:"at"`
	Less int       `json:"less"`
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
	k := newKnown(kept, all, log, keep)
	k.straight = newKnown(straight, all, log, keep)
	return k
}

func newKnown(kept Kept, all *names, log *slog.Logger, keep func()) *Known {
	kept.Names, kept.Straight, kept.Roads = nil, nil, maps.Clone(kept.Roads)
	if kept.Roads == nil {
		kept.Roads = map[string]Road{}
	}
	for r, road := range kept.Roads {
		if road.Less < lessFirst || road.Less > lessMost {
			delete(kept.Roads, r)
		}
	}
	return &Known{log: log, keep: keep, names: all, kept: kept, silent: map[string]int{}, measured: map[string]int{}, counting: map[string]chan struct{}{}}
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
	maps.DeleteFunc(out.Roads, func(_ string, r Road) bool { return now.Sub(r.At) >= roadFor })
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

// TTL is through how many routers a decoy to addr is to go: as was measured
// within roadFor, or is now, dialling with d.
func (k *Known) TTL(ctx context.Context, d *net.Dialer, addr netip.AddrPort) (int, error) {
	if k == nil {
		k = NewKnown(Kept{}, nil, nil)
	}
	at := roadOf(addr.Addr())
	for {
		k.mu.Lock()
		if time.Now().Before(k.kept.Rests) {
			k.mu.Unlock()
			return 0, errRests
		}
		if r, ok := k.kept.Roads[at]; ok && time.Since(r.At) < roadFor {
			k.mu.Unlock()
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
	network := "tcp6"
	if addr.Addr().Unmap().Is4() {
		network = "tcp4"
	}
	far, err := Distance(ctx, d, network, netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()).String())
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.counting, at)
	close(done)
	if err != nil {
		return 0, err
	}
	r := Road{Far: far, At: time.Now(), Less: max(k.kept.Roads[at].Less, lessFirst)}
	if len(k.kept.Roads) >= keptRoads {
		clear(k.kept.Roads)
	}
	k.kept.Roads[at] = r
	k.log.Debug("how far the server is was measured, for a decoy", "routers", far, "fewer", r.Less)
	k.keepLocked()
	return r.ttl()
}

func (r Road) ttl() (int, error) {
	if r.Far < nearest || r.Far <= r.Less {
		return 0, fmt.Errorf("%w: %d routers", errNear, r.Far)
	}
	return r.Far - r.Less, nil
}

// Arrived notes that a decoy to addr arrived: the next goes through one router
// fewer, and none any more where as few as can be were too many.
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
	if r.Less++; r.Less > lessMost {
		delete(k.kept.Roads, at)
		k.restLocked("they arrive, however few routers they go through")
		return
	}
	k.kept.Roads[at] = r
	k.log.Debug("a decoy arrived at the server: the next goes through one router fewer", "routers", r.Far, "fewer", r.Less)
	k.keepLocked()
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
	if answered {
		delete(k.silent, at)
		delete(k.measured, at)
		return
	}
	if k.silent[at]++; k.silent[at] < silentMost {
		return
	}
	delete(k.silent, at)
	if k.measured[at]++; k.measured[at] > 1 {
		delete(k.measured, at)
		k.restLocked("nothing answers behind them")
		return
	}
	delete(k.kept.Roads, at) // measured anew
	k.keepLocked()
}

func (k *Known) restLocked(why string) {
	k.kept.Rests = time.Now().Add(restsFor)
	k.log.Info("no decoy goes on this network for a while", "why", why)
	k.keepLocked()
}
