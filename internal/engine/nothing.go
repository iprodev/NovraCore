// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/resolverlists"
	"github.com/iprodev/novracore/internal/scan"
	nsession "github.com/iprodev/novracore/internal/session"
)

// A network may be silent: nothing that goes out is answered, over TCP, UDP or DNS, for
// some seconds or some minutes, and then all is as before. What was begun meanwhile would
// be waited for for as long as a way may take to be made (buildTimeout), and one way after
// another: a round of connecting took more than five minutes, in which most ways had one
// turn, long over when the network was back. So a try that nobody answered, no connection
// made and no packet come, is waited for only for so long after it last got any further; and
// one that was answered for as long as ever, however slow the line is. What goes to the CDN
// hidden behind something else is not tried in a round in which no connection to it could be
// made at all: that is not for the name it shows. And a round in which nobody at all answered
// says nothing of the ways: none counts as one that failed for it.
//
// The status says so then, and in Iran whether it is the way out of the country alone that is
// silent: a name of the country's own is asked of the resolvers inside it, beside the next
// round.
var (
	// nothingMost is for how long nothing is done in a try that nobody answered, for it to
	// be given up; nothingRTC, of one over WebRTC, whose steps the device's own does not
	// tell; and nothingDNS, for how long nobody says anything in one over DNS, and in the
	// search for resolvers that it may begin with: in one that comes up somebody always does.
	nothingMost = 10 * time.Second
	nothingRTC  = 15 * time.Second
	nothingDNS  = 20 * time.Second

	// insideName is the name asked for, insideMost how long the answers are waited for, and
	// insideEvery how often it is asked for at the most on a network.
	insideName  = "nic.ir."
	insideMost  = 3 * time.Second
	insideEvery = 5 * time.Minute
)

// What the status says of a network on which nothing answers (Status.Silent).
const (
	SilentAll     = "all"     // nobody answers
	SilentOutside = "outside" // resolvers inside the country do, and nobody outside it
)

// errNothing is why a try was given up so.
var errNothing = fmt.Errorf("nobody answered, and it is waited for no longer (%w)", context.DeadlineExceeded)

// nothingFor is for how long, in a try of c.
func nothingFor(c config.Chain) time.Duration {
	switch {
	case c.OverDNS():
		return knob(&nothingDNS)
	case c.Session != nil && c.Session.Type == nsession.WebRTCName:
		return knob(&nothingRTC)
	}
	return knob(&nothingMost)
}

// whileAnswered is ctx for the try of a way of c that gets through steps: it ends as well,
// with errNothing, once nothing was done in it for as long as nothingFor says, and nobody
// had answered it; or, over DNS, once nobody said anything for so long. over ends it.
func whileAnswered(ctx context.Context, c config.Chain, steps *phase.Phases) (_ context.Context, over func()) {
	ctx, stop := context.WithCancelCause(ctx)
	if c.Peer() == "" {
		return ctx, func() { stop(nil) } // to where Novra's server is not has rules of its own (warp.go)
	}
	most, quiet := nothingFor(c), steps.Still
	if c.OverDNS() {
		quiet = steps.Unheard
	}
	go func() {
		for left := most; left > 0; left = most - quiet() {
			select {
			case <-time.After(left):
			case <-ctx.Done():
				return
			}
			if !c.OverDNS() && steps.Answered() != phase.Nobody || steps.Done(phase.Up) {
				return
			}
		}
		stop(errNothing)
	}()
	return ctx, func() { stop(nil) }
}

// hears notes that who answered a try of the round.
func (r *round) hears(who phase.Whom) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.heard = max(r.heard, who)
}

// endedLocked notes who answered the try of c that got through steps, which is over. Under
// r.mu.
func (r *round) endedLocked(c config.Chain, steps *phase.Phases) {
	delete(r.every, steps)
	if r.heard = max(r.heard, steps.Answered()); roadOf(c) != none {
		if steps.Done(phase.Connect) {
			r.reached[roadOf(c)] = true
		} else {
			r.unreached[roadOf(c)] = true
		}
	}
}

// answeredBy is who answered the round's tries, those under way among them.
func (r *round) answeredBy() phase.Whom {
	r.mu.Lock()
	defer r.mu.Unlock()
	who := r.heard
	for steps := range r.every {
		who = max(who, steps.Answered())
	}
	return who
}

// failedTry takes a try of c, which came to nothing in the round, and keeps what is to be
// told of it until the round is over (sortOut).
func (e *Engine) failedTry(s *session, now *round, c config.Chain, a attempt) {
	switch why(a.err) {
	case "account", "ech_rejected", "no_traffic", "tls", "refused", "reset":
		now.hears(phase.Outside) // somebody was there to say so
	}
	one, ok := e.toTell(s, now.network, c, a)
	if !ok {
		return
	}
	now.mu.Lock()
	defer now.mu.Unlock()
	if now.sorted {
		e.keepUntold(one)
		return
	}
	now.untold = append(now.untold, one)
}

// sortOut keeps, the round being over, what is to be told of the tries that came to nothing
// in it. Of rounds in a row in which nobody answered, of which a silent network sees one a
// minute, it is the first alone that is told of: they say the same, and that nothing of the
// ways, and what else is kept to be told would make room for them.
func (e *Engine) sortOut(now *round) {
	if n := now.alike.Swap(0); n > 0 {
		e.log.Info("nobody answered these ways in this round either", "ways", n)
	}
	silent := now.answeredBy() == phase.Nobody
	now.mu.Lock()
	defer now.mu.Unlock()
	q := &e.silence
	q.mu.Lock()
	defer q.mu.Unlock()
	if !silent || q.network != now.network {
		q.network, q.rounds = now.network, 0
	}
	if silent && len(now.untold) > 0 {
		q.rounds++
	}
	if q.rounds <= 1 {
		e.keepUntold(now.untold...)
	}
	now.untold, now.sorted = nil, true
}

// saysAgain notes that a try of the round came to what one came to in the round before:
// nobody answered it.
func (r *round) saysAgain() { r.alike.Add(1) }

// wasSilent reports whether nobody answered in the last round, one on network.
func (e *Engine) wasSilent(network string) bool {
	q := &e.silence
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.rounds > 0 && q.network == network
}

// outOfReach reports whether no connection could be made in the round to where ways by the
// road by go, one having been tried.
func (r *round) outOfReach(by road) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.unreached[by] || r.reached[by] {
		return false
	}
	for _, t := range r.under {
		if t.by == by && t.steps.Done(phase.Connect) {
			return false
		}
	}
	return true
}

// silence is what came of asking the resolvers inside the country: when, on which network
// (netLooks.changes), and whether one answered; calls, how often the status was to say that
// somebody answers again; and how many rounds in a row nobody answered in, on network.
type silence struct {
	mu       sync.Mutex
	network  string
	rounds   int
	asked    time.Time
	changes  int
	answered bool
	calls    int
}

// tellSilence has the status say whether anybody answered in the round now, which is over,
// no way having connected; ctx ends with connecting.
func (e *Engine) tellSilence(ctx context.Context, s *session, now *round) {
	inIran := e.countryOn(now.network, s.held().Chains) == "IR"
	switch who := now.answeredBy(); {
	case who == phase.Inside && inIran:
		e.setSilent(SilentOutside)
		return
	case who != phase.Nobody:
		e.unsilent()
		return
	case !inIran:
		e.setSilent(SilentAll)
		return
	}
	q := &e.silence
	q.mu.Lock()
	if q.changes == now.changes && !q.asked.IsZero() && time.Since(q.asked) < knob(&insideEvery) {
		answered := q.answered
		q.mu.Unlock()
		e.setSilent(silentBut(answered))
		return
	}
	q.asked, q.changes, q.answered = time.Now(), now.changes, false
	calls := q.calls
	q.mu.Unlock()
	s.work.Go(func() {
		asked, answered := e.askInside(ctx)
		if ctx.Err() != nil {
			return
		}
		e.log.Info("nobody answered in the round: a name of the country's own was asked of the resolvers inside it", "asked", asked, "answered", answered)
		q.mu.Lock()
		q.answered = answered > 0
		same := q.calls == calls && q.changes == now.changes
		q.mu.Unlock()
		if same {
			e.setSilent(silentBut(answered > 0))
		}
	})
}

// silentBut is what the status says, inside being whether a resolver inside the country
// answers.
func silentBut(inside bool) string {
	if inside {
		return SilentOutside
	}
	return SilentAll
}

// askInside asks the resolvers inside Iran, all at once, for a name of the country's own, and
// returns how many were asked and how many answered.
func (e *Engine) askInside(ctx context.Context) (asked, answered int) {
	list := insideList
	if e.cfg.inside != nil {
		list = e.cfg.inside
	}
	resolvers := list()
	ctx, stop := context.WithTimeout(ctx, knob(&insideMost))
	defer stop()
	return len(resolvers), scan.Answer(ctx, resolvers, insideName)
}

// insideList are the resolvers inside Iran.
var insideList = func() []carrier.Endpoint {
	raw, err := resolverlists.Read(discover.ListIran)
	if err != nil {
		return nil
	}
	list, _ := scan.ParseTargets(bytes.NewReader(raw), 1000)
	return list
}

// unsilent has the status say no more that nobody answers.
func (e *Engine) unsilent() {
	e.silence.mu.Lock()
	e.silence.calls++
	e.silence.mu.Unlock()
	e.setSilent("")
}

// setSilent puts in the status what is said of a network on which nothing answers, while the
// engine connects.
func (e *Engine) setSilent(v string) {
	e.mu.Lock()
	if e.status.State != StateConnecting && e.status.State != StateReconnecting {
		v = ""
	}
	changed := e.status.Silent != v
	e.status.Silent = v
	e.mu.Unlock()
	if changed {
		e.publishStatus()
	}
}

// countryOn is the country network is in, by its code; "" where that is not known: where the
// server saw the device on it, else what a mobile network's own codes say, else where one of
// the servers of chains last saw the device.
func (e *Engine) countryOn(network string, chains []config.Chain) string {
	m, ok := e.cfg.Memory.(HintMemory)
	if !ok {
		return countryOf(operatorOf(network))
	}
	at, _ := m.RecallPlace(network)
	var you relay.Place
	for _, c := range chains {
		if peer := c.Peer(); peer != "" && you.Country == "" {
			h, _ := m.RecallHints(peer)
			you = h.You
		}
	}
	return cmp.Or(at.Country, countryOf(operatorOf(network)), you.Country)
}
