// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// What a device saw of its ways lately, by network. Where it is, what
// gets through changes by the hour and from town to town on the same
// operator, so what worked yesterday is worth less than what worked an
// hour ago: each count fades by half every freshHalfLife. The order a
// profile's chains are tried in comes from it, the servers' hints being
// what is believed before the device has seen anything itself.
//
// A way that connected counts for it, and one that went on to hold (up and
// answering for heldAfter); one that failed against it, and one lost
// within seconds of being made twice (a way that connects and dies is
// what a network that cuts connections looks like, and the worst to be
// on), where the loss was the way's and not a stalling line's
// (transport.WayNews.Counted).
const (
	freshHalfLife = 3 * time.Hour
	// youngTwice: losses within it are one (a session's lanes are lost
	// together).
	youngTwice = 3 * time.Second
	// believed is how many tries the hints count as: the device's own
	// outweigh them after a few.
	believed = 2.0
	// trusted is the weight of the device's own fresh tries over which a
	// remembered chain that did badly lately is not taken first.
	trusted = 1.5
	// The most networks, and chains on each, kept.
	freshNetworks = 16
	freshChains   = 48
)

// Tally is a way's fading counts on a network.
type Tally struct {
	OK     float64   `json:"ok,omitempty"`
	Failed float64   `json:"failed,omitempty"`
	Young  float64   `json:"young,omitempty"`
	Held   float64   `json:"held,omitempty"`
	At     time.Time `json:"at"`
	// Small is when a connection of it was last given up having carried
	// less than it must since it connected, Big when one last carried
	// enough, Proven when its kind took the session after a proof;
	// Tries, how often it fell back after one (small.go).
	Small  time.Time `json:"small,omitzero"`
	Big    time.Time `json:"big,omitzero"`
	Proven time.Time `json:"proven,omitzero"`
	Tries  int       `json:"tries,omitempty"`
	// Short is when a way of it was last stopped soon after it was taken,
	// having brought what it was filled with; Brought, how much; and ToCDN,
	// that it goes to a CDN over TCP, Over3, over HTTP/3 (short.go).
	Short   time.Time `json:"short,omitzero"`
	Brought uint64    `json:"brought,omitempty"`
	ToCDN   bool      `json:"to_cdn,omitempty"`
	Over3   bool      `json:"over3,omitempty"`
	// Texts is what was written for the network, of a way that begins with that
	// (textsOn): what it did with something else says nothing.
	Texts string `json:"texts,omitempty"`
	// lastYoung is when the last way was lost young.
	lastYoung time.Time
}

// faded returns t as it stands at now.
func (t Tally) faded(now time.Time) Tally {
	if t.At.IsZero() || !now.After(t.At) {
		return t
	}
	f := math.Exp2(-now.Sub(t.At).Hours() / freshHalfLife.Hours())
	t.OK, t.Failed, t.Young, t.Held = t.OK*f, t.Failed*f, t.Young*f, t.Held*f
	t.At = now
	return t
}

// weight is how much was seen.
func (t Tally) weight() float64 { return t.OK + t.Held + t.Failed + 2*t.Young }

// score is how likely the way is to work and hold, believing prior (the
// hints, or ½) as much as believed tries.
func (t Tally) score(prior float64) float64 {
	good := t.OK + t.Held
	return (good + believed*prior) / (t.weight() + believed)
}

// OrderMemory says when the user last put a profile's ways in another
// order: what the ways did before that does not stand before it.
type OrderMemory interface {
	OrderedAt(profile string) time.Time
}

// userOrdered forgets what profile's chains did on network before the
// user last put them in another order, so that the order the user set is
// what is tried until the ways do something again.
func (e *Engine) userOrdered(profile config.Profile, network string) {
	m, ok := e.cfg.Memory.(OrderMemory)
	if !ok {
		return
	}
	ordered := m.OrderedAt(profile.ID)
	if ordered.IsZero() {
		return
	}
	f := &e.freshTallies
	f.mu.Lock()
	defer f.mu.Unlock()
	chains := e.freshLocked()[network]
	for _, c := range profile.Chains {
		d := c.Digest()
		if t := chains[d]; t != nil && t.At.Before(ordered) {
			delete(chains, d)
			f.dirty = true
		}
	}
}

// FreshMemory keeps the tallies between runs, as JSON.
type FreshMemory interface {
	RememberFresh(json.RawMessage) error
	RecallFresh() json.RawMessage
}

type freshTallies struct {
	mu     sync.Mutex
	nets   map[string]map[string]*Tally // network → chain digest → tally
	loaded bool
	dirty  bool
	saved  time.Time
}

type freshOutcome int

const (
	connectedOnce freshOutcome = iota
	failedOnce
	lostYoung
	heldLong
	// What a connection carried: less than it must, given up; or
	// enough; and that its kind took the session after a proof.
	carriedSmall
	carriedBig
	provenOnce
	// stoppedShort: stopped soon after it was taken for one that carries.
	stoppedShort
)

// fresh returns the tallies, read from the memory the first time.
func (e *Engine) freshLocked() map[string]map[string]*Tally {
	f := &e.freshTallies
	if !f.loaded {
		f.loaded = true
		f.nets = map[string]map[string]*Tally{}
		if m, ok := e.cfg.Memory.(FreshMemory); ok {
			var kept map[string]map[string]Tally
			if raw := m.RecallFresh(); len(raw) > 0 && json.Unmarshal(raw, &kept) == nil {
				for n, chains := range kept {
					f.nets[n] = map[string]*Tally{}
					for d, t := range chains {
						f.nets[n][d] = &t
					}
				}
			}
		}
	}
	return f.nets
}

// noteSmall notes that a connection of c carried little on network, its
// kind having fallen back so tries times.
func (e *Engine) noteSmall(network string, c config.Chain, tries int, now time.Time) {
	e.noteWith(network, c, carriedSmall, now, func(t *Tally) { t.Tries = tries })
}

// note counts what happened to chain c on network.
func (e *Engine) note(network string, c config.Chain, what freshOutcome, now time.Time) {
	e.noteWith(network, c, what, now, nil)
}

// noteWith is note, with also, if set, run on the tally.
func (e *Engine) noteWith(network string, c config.Chain, what freshOutcome, now time.Time, also func(*Tally)) {
	texts := e.textsOn(network, c)
	f := &e.freshTallies
	f.mu.Lock()
	nets := e.freshLocked()
	chains := nets[network]
	if chains == nil {
		if len(nets) >= freshNetworks {
			delete(nets, oldestNetwork(nets))
		}
		chains = map[string]*Tally{}
		nets[network] = chains
	}
	d := c.Digest()
	t := chains[d]
	if t == nil {
		if len(chains) >= freshChains {
			delete(chains, oldestChain(chains))
		}
		t = &Tally{}
		chains[d] = t
	}
	if t.Texts != texts {
		*t = Tally{Texts: texts}
	}
	*t = t.faded(now)
	t.At = now
	switch what {
	case connectedOnce:
		t.OK++
	case failedOnce:
		t.Failed++
	case lostYoung:
		// The connection it made did not work after all.
		if now.Sub(t.lastYoung) >= youngTwice {
			t.Young++
			t.OK = max(0, t.OK-1)
		}
		t.lastYoung = now
	case heldLong:
		t.Held++
	case carriedSmall:
		t.Small = now
	case carriedBig:
		t.Big = now
	case provenOnce:
		t.Proven = now
	case stoppedShort:
		t.Short = now
	}
	if also != nil {
		also(t)
	}
	f.dirty = true
	save := now.Sub(f.saved) >= time.Minute
	var copied map[string]map[string]Tally
	if save {
		f.saved, f.dirty = now, false
		copied = copyTallies(nets)
	}
	f.mu.Unlock()
	if save {
		e.saveFresh(copied)
	}
}

// keepFresh writes the tallies to the memory, if they changed since.
func (e *Engine) keepFresh() {
	f := &e.freshTallies
	f.mu.Lock()
	if !f.dirty {
		f.mu.Unlock()
		return
	}
	f.saved, f.dirty = time.Now(), false
	copied := copyTallies(f.nets)
	f.mu.Unlock()
	e.saveFresh(copied)
}

func (e *Engine) saveFresh(t map[string]map[string]Tally) {
	if m, ok := e.cfg.Memory.(FreshMemory); ok {
		raw, err := json.Marshal(t)
		if err == nil {
			err = m.RememberFresh(raw)
		}
		if err != nil {
			e.log.Debug("what the ways did lately could not be kept", "err", err)
		}
	}
}

func copyTallies(nets map[string]map[string]*Tally) map[string]map[string]Tally {
	out := make(map[string]map[string]Tally, len(nets))
	for n, chains := range nets {
		out[n] = make(map[string]Tally, len(chains))
		for d, t := range chains {
			out[n][d] = *t
		}
	}
	return out
}

func oldestNetwork(nets map[string]map[string]*Tally) string {
	key, at := "", time.Time{}
	for n, chains := range nets {
		var latest time.Time
		for _, t := range chains {
			if t.At.After(latest) {
				latest = t.At
			}
		}
		if key == "" || latest.Before(at) {
			key, at = n, latest
		}
	}
	return key
}

func oldestChain(chains map[string]*Tally) string {
	key, at := "", time.Time{}
	for d, t := range chains {
		if key == "" || t.At.Before(at) {
			key, at = d, t.At
		}
	}
	return key
}

// tally returns chain c's counts on network as they stand now.
func (e *Engine) tally(network string, c config.Chain, now time.Time) Tally {
	texts := e.textsOn(network, c)
	f := &e.freshTallies
	f.mu.Lock()
	defer f.mu.Unlock()
	if t := e.freshLocked()[network][c.Digest()]; t != nil && t.Texts == texts {
		return t.faded(now)
	}
	return Tally{}
}

// orderFresh is orderAll without the chains in a form that is not to be tried
// on network yet (helloWaits).
func (e *Engine) orderFresh(chains []config.Chain, remembered, network string, now time.Time) []int {
	return slices.DeleteFunc(e.orderAll(chains, remembered, network, now), func(i int) bool { return e.helloWaits(network, chains[i]) })
}

// orderAll returns the order a profile's chains are tried in on
// network: the one remembered first, unless it did badly lately; then by
// what the device saw of them lately, believing the hints before that;
// those nothing is known of in the link's order, the ways through a CDN in
// that of their forms (byForms); and those that go over short connections there by
// the room each has (byRoom).
func (e *Engine) orderAll(chains []config.Chain, remembered, network string, now time.Time) []int {
	hints := e.hintsFor(chains, network)
	first := e.byForms(network, chains, order(chains, ""))
	if k := slices.IndexFunc(first, func(i int) bool { return remembered != "" && chains[i].Digest() == remembered }); k > 0 {
		i := first[k]
		first = slices.Insert(slices.Delete(first, k, k+1), 0, i)
	}
	if len(first) < 2 {
		return first
	}
	type known struct {
		score float64
		ms    int
	}
	of := make(map[int]known, len(first))
	for _, i := range first {
		prior, ms := 0.5, 0
		if h, ok := hints[i]; ok {
			prior, ms = h.score, h.ms
		}
		of[i] = known{e.tally(network, chains[i], now).score(prior), ms}
	}
	head, rest := first[:0:0], first
	if remembered != "" && chains[first[0]].Digest() == remembered {
		t := e.tally(network, chains[first[0]], now)
		if t.weight() < trusted || of[first[0]].score >= 0.5 {
			head, rest = first[:1], first[1:]
		}
	}
	rest = slices.Clone(rest)
	slices.SortStableFunc(rest, func(a, b int) int {
		if c := cmp.Compare(of[b].score, of[a].score); c != 0 {
			return c
		}
		if of[a].ms > 0 && of[b].ms > 0 {
			return cmp.Compare(of[a].ms, of[b].ms)
		}
		return 0
	})
	return append(slices.Clone(head), e.byRoom(network, chains, rest)...)
}

// noteRace counts a race's ending: the chain that connected, and those
// that failed (not those called off because another connected, nor those
// whose server refused the user: that is the account, not the way; nor those
// that went silent as the device slept; those that did so by themselves once
// up are counted apart: settle).
func (e *Engine) noteRace(network string, chains []config.Chain, won int, failures []failureOf, now time.Time) {
	if won >= 0 {
		e.note(network, chains[won], connectedOnce, now)
	}
	for _, f := range failures {
		var refused *noise.RefusedError
		if f.err == nil || errors.Is(f.err, context.Canceled) || errors.Is(f.err, errChoked) || errors.Is(f.err, errSlept) || errors.As(f.err, &refused) {
			continue
		}
		e.note(network, chains[f.index], failedOnce, now)
	}
}

type failureOf struct {
	index int
	err   error
}

// failures are chains that failed in a round not over yet.
type failures struct {
	mu   sync.Mutex
	list []failureOf
}

func (f *failures) add(one failureOf) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if slices.ContainsFunc(f.list, func(o failureOf) bool { return o.index == one.index }) {
		return // it had another turn
	}
	f.list = append(f.list, one)
}

// take returns them, and forgets them.
func (f *failures) take() []failureOf {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.list
	f.list = nil
	return list
}

// noteWay counts a way's news: one that held (its first connection's), or
// one lost young where that was the way's doing.
func (e *Engine) noteWay(network string, c config.Chain, n transport.WayNews, now time.Time) {
	switch {
	case n.Held && n.Lane == 0:
		e.note(network, c, heldLong, now)
	case n.Lost && n.Counted && n.Lived < transport.YoungFor:
		e.note(network, c, lostYoung, now)
	}
}
