// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
)

// Some ways over UDP begin with packets written for the network (config.FormOwn,
// config.FormH3Own; package firsts): by the user (config.WaysSettings.Firsts), or by the
// owner of the server, who may write others for each network and whose server tells them to
// each client that has connected (relay.Hints.Firsts). Where nothing was written for the
// network the device is on such a way is none: it is not tried there, nor shown.
//
// Of several beginnings, the one behind which a connection was made last on the network goes
// first, then those that were answered there, then those that were not tried, and last those
// that no answer came to again and again. And what became of such a way counts for as long as
// the same is written there: other packets are another matter.
type ownFirsts struct {
	mu   sync.Mutex
	user []firsts.Beginning
	// last is by the network and the kind of way (ownKind); loaded, once what was kept
	// between runs was read.
	last   map[string]ownLast
	loaded bool
	// texts are what a chain was last seen with on a network, for what the engine saw of it
	// (steady.go) to be forgotten when that changes.
	texts map[string]string
	// told is what was written for the network the device was on, by the server, when those
	// that listen were last told that a profile is not what it was (tellWritten).
	told map[string]string
	// silent and answered gather the log's lines of connections behind a beginning that came
	// to nothing: a way to a CDN tries each towards several addresses, a moment apart.
	silent, answered *logsum.Gatherer
}

// ownLast is what is known of the beginnings on a network, each by firsts.Digest: Good, the
// one a connection was made behind last, and Of, how each fared.
type ownLast struct {
	Good string              `json:"good,omitempty"`
	Of   map[string]ownFared `json:"of,omitempty"`
	At   time.Time           `json:"at"`
}

// ownFared is how often what was sent behind a beginning was answered, whether a connection
// was made or not, and how often it was not. What went within ownRound of the first, to
// several addresses, is one try, answered where one of them was.
type ownFared struct {
	Answered int       `json:"answered,omitempty"`
	Silent   int       `json:"silent,omitempty"`
	At       time.Time `json:"at"`            // when the last try was
	Was      bool      `json:"was,omitempty"` // it was answered
}

// ownRound is how long one try takes (ownFared); ownOften, how many without an answer are
// many; and ownCounts, how many are kept count of: then both numbers are halved, for what was
// long ago says less.
var ownRound = 10 * time.Second

const (
	ownOften  = 3
	ownCounts = 32
)

// told counts a try at now, and reports whether it changed anything.
func (f *ownFared) told(answered bool, now time.Time) bool {
	switch same := now.Sub(f.At) < knob(&ownRound); {
	case same && (f.Was || !answered):
		return false
	case same:
		f.Silent, f.Answered = max(f.Silent-1, 0), f.Answered+1
	case answered:
		f.Answered++
	default:
		f.Silent++
	}
	if f.Was = answered; now.Sub(f.At) >= knob(&ownRound) {
		f.At = now
	}
	if f.Answered+f.Silent > ownCounts {
		f.Answered, f.Silent = f.Answered/2, f.Silent/2
	}
	return true
}

// place is which of those tried on a network it goes with, the first being that behind which
// a connection was made last: those that are answered, one of four times at the least; those
// of which little is known; and those that are not.
func (f ownFared) place() int {
	switch {
	case f.Answered > 0 && 3*f.Answered >= f.Silent:
		return 1
	case f.Silent < ownOften:
		return 2
	}
	return 3
}

const (
	// ownName is what ownFirsts.last is kept under between runs, ownKept how long one is,
	// ownMost how many are, and ownBeginnings of how many beginnings each says how they fared.
	ownName       = "firsts"
	ownKept       = 30 * 24 * time.Hour
	ownMost       = 64
	ownBeginnings = 32
)

// applyFirsts takes what the user wrote.
func (e *Engine) applyFirsts(list []firsts.Beginning) {
	o := &e.own
	o.mu.Lock()
	defer o.mu.Unlock()
	o.user = slices.Clone(list)
}

// firstsOn is what is written for network, for the ways to the server peer.
func (e *Engine) firstsOn(network, peer string) []firsts.Beginning {
	o := &e.own
	o.mu.Lock()
	user := o.user
	o.mu.Unlock()
	if len(user) > 0 {
		return user
	}
	m, ok := e.cfg.Memory.(HintMemory)
	if !ok || peer == "" {
		return nil
	}
	hints, _ := m.RecallHints(peer)
	if hints.Firsts.Empty() {
		return nil
	}
	return firsts.On(nil, hints.Firsts, e.placeKeys(network, hints.You))
}

// textsOn tells what is written for network, for a way like c that begins with it, from what
// was written there before; "" for nothing, and for a way that does not.
func (e *Engine) textsOn(network string, c config.Chain) string {
	if !c.BeginsWithOwn() {
		return ""
	}
	return firsts.Digest(e.firstsOn(network, c.Peer()))
}

// noneWritten reports whether c begins with what is written for the network, and nothing is
// for this one. What the engine saw of c there is forgotten where that is another than when
// it was asked last.
func (e *Engine) noneWritten(network string, c config.Chain) bool {
	if !c.BeginsWithOwn() {
		return false
	}
	texts := e.textsOn(network, c)
	o, key := &e.own, network+"\x00"+c.Digest()
	o.mu.Lock()
	before, seen := o.texts[key]
	if o.texts == nil || len(o.texts) >= 4*ownMost {
		o.texts = map[string]string{}
	}
	o.texts[key] = texts
	o.mu.Unlock()
	if seen && before != texts {
		e.steady.forget(network, c)
	}
	return texts == ""
}

// Unwritten are the places of the chains that begin with what is written for the network,
// where nothing is for the one the device is on now: for a user interface to leave them out.
func (e *Engine) Unwritten(chains []config.Chain) (places []int) {
	network := ""
	for i, c := range chains {
		if c.BeginsWithOwn() {
			if network == "" {
				network = e.networkNow()
			}
			if len(e.firstsOn(network, c.Peer())) == 0 {
				places = append(places, i)
			}
		}
	}
	return places
}

// tellWritten tells those that listen that the profile connected has other ways than it had
// (Unwritten), where what its server peer gives for network is not what it was.
func (e *Engine) tellWritten(network, peer string) {
	texts := firsts.Digest(e.firstsOn(network, peer))
	o := &e.own
	o.mu.Lock()
	changed := o.told[peer] != texts
	if o.told == nil || len(o.told) >= ownMost {
		o.told = map[string]string{}
	}
	o.told[peer] = texts
	o.mu.Unlock()
	if id := e.Status().Profile; changed && id != "" {
		e.TellProfile(id)
	}
}

// ownKind is the kind of way c is, for which of the beginnings gets through: to a CDN is
// another road than straight to a server.
func ownKind(c config.Chain) string {
	kind, _ := limitKind(c)
	return strings.TrimSuffix(cmp.Or(kind, c.Session.Type), "-own")
}

// firstsOf is what a way of c is given to begin with (transport.Env.Firsts).
func (e *Engine) firstsOf(c config.Chain) func() transport.Firsts {
	if !c.BeginsWithOwn() {
		return nil
	}
	return func() transport.Firsts {
		network := e.networkNow()
		list := e.inTurn(network, c, e.firstsOn(network, c.Peer()))
		return transport.Firsts{List: firsts.Read(list), Fared: func(name string, how transport.FirstFared, to transport.Address) {
			i := slices.IndexFunc(list, func(b firsts.Beginning) bool { return b.Name == name })
			if i < 0 {
				return
			}
			e.firstFared(network, c, list[i], how, to)
		}}
	}
}

// inTurn is list in the order to try them in.
func (e *Engine) inTurn(network string, c config.Chain, list []firsts.Beginning) []firsts.Beginning {
	o := &e.own
	o.mu.Lock()
	defer o.mu.Unlock()
	e.loadOwnLocked()
	last, ok := o.last[network+"\x00"+ownKind(c)]
	if !ok || network == "" {
		return list
	}
	place := func(b firsts.Beginning) int {
		one := firsts.Digest([]firsts.Beginning{b})
		if one == last.Good {
			return 0
		}
		return last.Of[one].place()
	}
	return slices.SortedStableFunc(slices.Values(list), func(a, b firsts.Beginning) int { return cmp.Compare(place(a), place(b)) })
}

// firstFared notes how a connection of c to the address to fared behind b on network, to be
// told to c's server, and which is to go first next time.
func (e *Engine) firstFared(network string, c config.Chain, b firsts.Beginning, how transport.FirstFared, to transport.Address) {
	kind := ownKind(c)
	switch how {
	case transport.FirstSilent:
		e.own.silent.Add(c.Digest(), b.Name, to.String(), "beginning", b.Name, "way", kind)
		e.untold.firstFared(network, c, relay.NameTry{Name: b.Name, Fate: relay.NameSilent})
	case transport.FirstAnswered:
		e.own.answered.Add(c.Digest(), b.Name, to.String(), "beginning", b.Name, "way", kind)
		e.untold.firstFared(network, c, relay.NameTry{Name: b.Name, Fate: relay.NameAnswered})
	case transport.FirstMade: // the server is told of it with the way (attempt.shown)
		e.own.say(c)
		e.log.Info("a connection was made behind packets written for this network", "beginning", b.Name, "way", kind)
	}
	if network == "" {
		return // another one may be the next
	}
	o, one := &e.own, firsts.Digest([]firsts.Beginning{b})
	o.mu.Lock()
	e.loadOwnLocked()
	key, now := network+"\x00"+kind, time.Now()
	last := o.last[key]
	fared := last.Of[one]
	changed := fared.told(how != transport.FirstSilent, now)
	if how == transport.FirstMade && last.Good != one {
		last.Good, changed = one, true
	}
	var raw json.RawMessage
	if changed {
		if last.At = now; last.Of == nil {
			last.Of = map[string]ownFared{}
		}
		last.Of[one] = fared
		for len(last.Of) > ownBeginnings {
			oldest := ""
			for k, f := range last.Of {
				if oldest == "" || f.At.Before(last.Of[oldest].At) {
					oldest = k
				}
			}
			delete(last.Of, oldest)
		}
		if o.last == nil {
			o.last = map[string]ownLast{}
		}
		o.last[key] = last
		for len(o.last) > ownMost {
			oldest := ""
			for k, l := range o.last {
				if oldest == "" || l.At.Before(o.last[oldest].At) {
					oldest = k
				}
			}
			delete(o.last, oldest)
		}
		raw, _ = json.Marshal(o.last)
	}
	o.mu.Unlock()
	if m, ok := e.cfg.Memory.(KeptMemory); ok && raw != nil {
		if err := m.Keep(ownName, raw); err != nil {
			e.log.Debug("which of the packets written for the network got through could not be kept", "err", err)
		}
	}
}

// say has the log say now how the connections of c fared behind each beginning: a line for
// each, with how many addresses that was so towards.
func (o *ownFirsts) say(c config.Chain) {
	o.silent.Say(c.Digest())
	o.answered.Say(c.Digest())
}

// forget leaves that out.
func (o *ownFirsts) forget(c config.Chain) {
	o.silent.Drop(c.Digest())
	o.answered.Drop(c.Digest())
}

// loadOwnLocked reads what was kept between runs, the first time. Under own.mu.
func (e *Engine) loadOwnLocked() {
	o := &e.own
	if o.loaded {
		return
	}
	o.loaded = true
	m, ok := e.cfg.Memory.(KeptMemory)
	if !ok {
		return
	}
	var kept map[string]ownLast
	if raw := m.Kept(ownName); len(raw) == 0 || json.Unmarshal(raw, &kept) != nil {
		return
	}
	for k, l := range kept {
		if time.Since(l.At) >= ownKept {
			delete(kept, k)
		}
	}
	o.last = kept
}
