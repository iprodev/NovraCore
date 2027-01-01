// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/awake"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/wire"
)

// That a way connected does not say that it carries. Networks in Iran let
// the first ten packets or so of each connection to some hosts through, and
// some tens of kilobytes of each to a CDN, and then stop it without a word.
// So a way that is made, to connect over, to be kept ready, or to be pinged,
// checked or measured, is filled by the server with transport.ProofSize over
// that one connection (transport.Prover), none of it counted as the user's:
// healthy once all of it came; choked where the way goes silent before; and
// not known where the server fills nothing, being of an older version, or
// the line is so slow that it takes longer than provesMost. A way over DNS
// is not filled: that alone would take it half a minute. A tunnel to WARP is
// filled by a server that is asked through it.
type health string

const (
	healthUnknown health = ""
	healthy       health = "healthy"
	choked        health = "choked"
)

// How long nothing comes, an answer being due, for a way to be choked; and
// the longest a proof is waited for: of a way checked while another is in
// use, of one the user waits for while connecting, and of one the session is
// to be moved to, now.
var (
	provesSilent = 2500 * time.Millisecond
	provesDoubt  = 1200 * time.Millisecond // for it to be suspected
	provesMost   = 10 * time.Second
	provesRace   = 5 * time.Second
	provesMove   = 3 * time.Second
	// provesShort is how soon short connections have to bring what the first way over them is
	// filled with (shortsDo).
	provesShort = 3 * time.Second
	// settleMost is the longest a way that went silent is waited for to
	// answer once another connection does: a line that stalled lets a new
	// one through first, and what was under way on an old one some seconds
	// later.
	settleMost = 6 * time.Second
)

// provesTaken is how many of the session's bytes the server has to have had over
// a way, besides having filled it, for the way to carry: where an upload waits
// for one, what is asked to see that it does waits behind that, and says
// nothing of the way.
const provesTaken = 32 << 10

// errChoked is a way that came up, and through which nothing more came after
// the first bytes.
var errChoked = errors.New("the network stopped the connection after its first packets")

// errSlept is a way that came up, and went silent as the device slept: that says nothing of it,
// and counts for nothing.
var errSlept = errors.New("the device slept meanwhile")

// proof is how a way fared, and what went and came on it by then.
type proof struct {
	health health
	asked  bool          // the way was filled
	lived  time.Duration // from when it was made until it was last heard
	heard  time.Time
	begun  time.Time // when its making was
	count  wire.Count
	came   uint64 // of what it was filled with
	over   bool   // it went silent, or was lost, as the device slept (slept)
}

// counts reports whether the way counts as one that worked, having
// connected: it carried what it was filled with, or was not filled.
func (p proof) counts() bool { return p.health == healthy || p.health == healthUnknown && !p.asked }

// slept reports whether the device slept since the way was last heard of: whether the network
// stopped it is not known then.
func (p proof) slept() bool { return awake.Through(p.begun, p.heard, time.Now()) > 0 }

// said is what a log says of whether the way carries.
func (p proof) said() string {
	if p.health == healthUnknown {
		return "not known"
	}
	return string(p.health)
}

func (p proof) attrs() []any {
	if !p.asked {
		return nil
	}
	out := []any{"filled KB", p.came >> 10}
	if p.count != (wire.Count{}) {
		out = append(out, "packets up", p.count.PacketsUp, "packets down", p.count.PacketsDown,
			"KB up", (p.count.BytesUp+512)>>10, "KB down", (p.count.BytesDown+512)>>10)
	}
	return append(out, "lived", p.lived.Round(100*time.Millisecond).String())
}

// provesOf is how the filling of ch's way stands, ok false where it is not
// filled.
func provesOf(ch *chain.Chain) (transport.Proof, bool) {
	if ch == nil {
		return transport.Proof{}, false
	}
	for _, st := range ch.Stages() {
		if p, ok := st.(transport.Prover); ok {
			return p.Proof()
		}
	}
	return transport.Proof{}, false
}

// carriedFill reports whether ch's own way carried as much as a way is
// filled with, whatever it was.
func carriedFill(ch *chain.Chain) bool {
	own, ok := ownOf(ch)
	return ok && own.Received >= transport.ProofSize
}

// prove waits for how the filling of ch's way goes, most at the longest.
// Its stages are to make the way no more meanwhile (quiet): the bytes must
// come over the one connection, though not over one port of the server's
// where the connection can go on over another. doubt, if not nil, is called once
// the way has been silent for provesDoubt.
func prove(ctx context.Context, ch *chain.Chain, most time.Duration, doubt func()) proof {
	end := time.NewTimer(most)
	defer end.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		p, ok := provesOf(ch)
		if !ok {
			return proof{}
		}
		out := proof{asked: true, lived: max(p.Heard.Sub(p.Made), 0), heard: p.Heard, begun: p.Begun, count: p.Count, came: p.Came}
		own, _ := ownOf(ch)
		switch {
		case p.Came >= p.Asked:
			out.health = healthy
			return out
		case p.Gone, (own.Silent > 0 || p.Due) && time.Since(p.Heard) >= silentMost(p) && !movingOf(ch):
			if out.over = out.slept(); !out.over {
				out.health = choked
			}
			return out
		case doubt != nil && (own.Silent > 0 || p.Due) && time.Since(p.Heard) >= max(knob(&provesDoubt), 3*p.RTT, 3*p.Behind):
			doubt()
			doubt = nil
		}
		select {
		case <-tick.C:
		case <-end.C:
			return out
		case <-ctx.Done():
			return out
		}
	}
}

// silentMost is how long nothing comes on a way, an answer being due, for it to
// be choked, p saying how soon it answers.
func silentMost(p transport.Proof) time.Duration {
	return max(knob(&provesSilent), 4*p.RTT, transport.BehindTimes*p.Behind)
}

// probeAndProve sees that ch, just built, carries: that a stream through it
// is answered (probe), or that the server takes what the session had to say
// (provesTaken); and that its way brings more than its first bytes.
// Both are asked at once. Where the way is choked the error is errChoked.
// On an error ch's stages are left quiet. doubt is prove's.
func (e *Engine) probeAndProve(ctx context.Context, ch *chain.Chain, targets []string, doubt func()) (proof, error) {
	return e.probeAndProveIn(ctx, ch, targets, knob(&provesRace), doubt)
}

// probeAndProveIn is probeAndProve, what the way is filled with waited for most at the longest.
func (e *Engine) probeAndProveIn(ctx context.Context, ch *chain.Chain, targets []string, most time.Duration, doubt func()) (proof, error) {
	quiet(ch, true)
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	probed := make(chan error, 1)
	go func() {
		err := e.probe(pctx, ch, targets)
		probed <- err
		if err != nil {
			cancel()
		}
	}()
	p := prove(pctx, ch, most, doubt)
	if p.health == choked || p.over {
		cancel()
		<-probed
		if p.over {
			return p, errSlept
		}
		return p, errChoked
	}
	// Silent after all, before what was asked was answered, or since.
	wentSilent := func() (proof, error) {
		if now, ok := provesOf(ch); ok {
			p.lived, p.heard, p.begun, p.count, p.came = max(now.Heard.Sub(now.Made), 0), now.Heard, now.Begun, now.Count, now.Came
		}
		if p.slept() {
			return p, errSlept
		}
		p.health = choked
		return p, errChoked
	}
	switch err := probedOrTaken(ch, probed); {
	case errors.Is(err, errChoked):
		cancel()
		<-probed
		return wentSilent()
	case err != nil && p.slept():
		return p, errSlept
	case err != nil:
		return p, fmt.Errorf("%s is up and %w: %w", ch.String(), errCarriesNothing, err)
	}
	itself := answersItself(ctx, ch)
	switch {
	case ctx.Err() != nil:
		return p, ctx.Err()
	case !itself:
		return wentSilent()
	}
	quiet(ch, false)
	return p, nil
}

// answersItself reports whether ch's own way answers, now that what was asked
// through ch was answered: that goes over any way of the session, and so over
// that of another chain which came up beside ch's while that one was silent.
// Such a one is waited for as any that is silent.
func answersItself(ctx context.Context, ch *chain.Chain) bool {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		own, ok := ownOf(ch)
		if !ok {
			return standing(ch) // lost meanwhile; or it cannot be told
		}
		if own.Silent == 0 {
			return true
		}
		if p, _ := provesOf(ch); own.Silent >= silentMost(p) && !movingOf(ch) {
			return false
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return false
		}
	}
}

// probedOrTaken waits for what the probe of ch comes to, or for its server to
// have taken enough over its way; or for the way, one that is filled, to go
// silent, which it may do later than it was looked at for that (prove), having
// carried others' bytes: errChoked.
func probedOrTaken(ch *chain.Chain, probed <-chan error) error {
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-probed:
			return err
		case <-tick.C:
			own, ok := ownOf(ch)
			switch p, filled := provesOf(ch); {
			case !ok:
			case own.Taken >= provesTaken:
				return nil
			case filled && own.Silent >= silentMost(p) && !movingOf(ch):
				return errChoked
			}
		}
	}
}

// silentSince reports whether nothing has come on ch's own way since heard,
// waiting for it as long again as it has been silent, settleMost at the most:
// asked once another connection answered.
func silentSince(ctx context.Context, ch *chain.Chain, heard time.Time) bool {
	end := time.Now().Add(min(max(time.Since(heard), knob(&provesSilent)), knob(&settleMost)))
	for {
		p, ok := provesOf(ch)
		switch {
		case !ok || p.Gone:
			return true
		case p.Heard.After(heard):
			return false
		case !time.Now().Before(end):
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// surelyChoked reports whether ch's way, choked by did's proof beside the way
// in use, was stopped by the network, and not silent with the whole line: the
// way in use answers, asked after ch's was last heard, and ch's does not.
func (e *Engine) surelyChoked(ctx context.Context, s *session, ch *chain.Chain, p proof) bool {
	in := e.out.active()
	if in == nil || in == ch {
		return false
	}
	if !heardOf(in).After(p.heard.Add(time.Second)) && e.askAll(ctx, in, s.settings.Health.Targets, knob(&deadProbe)) != nil {
		return false
	}
	return silentSince(ctx, ch, p.heard)
}

// round is one round of connecting: which of its ways answered, and when,
// and those that went silent after their first bytes, each kept open until
// it is told whether the network stopped it or the line stalled (settle).
type round struct {
	// network is the one it is made on, for what is found there, and changes how often it was
	// another before (netlook.go); ahead, until when what is searched for ahead of a chain's
	// turn is; and anyWay, that a way which is stopped after its first packets is taken all
	// the same.
	network string
	changes int
	ahead   context.Context
	anyWay  bool
	// again: nobody answered in the round before, and what nobody answers in this one is not
	// said again (heldlog.go); said is how many tries that was so of, in place of their lines.
	again bool
	alike atomic.Int32

	mu   sync.Mutex
	over bool
	// left: the device came to be on another network, no way having connected (netlook.go).
	left     bool
	answered []wayAnswered
	silent   []silentWay
	tries    map[int]attempt   // of those that connected
	begun    map[int]time.Time // the chains tried, and since when
	// Of the ways that begin in one form and another (hellos.go): suspects, the roads
	// on which one may have been stopped for the name it showed; hidden, that one
	// through a CDN whose own name was not to be seen came up and was stopped after
	// its first packets all the same; mute, the servers straight to which one was not
	// answered, or not after its first packets, without being cut; under, the tries
	// under way, by their chain; and gone, those that came to nothing as they began.
	suspects map[road]bool
	hidden   bool
	mute     map[string]bool
	under    map[int]formTry
	gone     []formTry
	// going are the tries under way of whatever kind but over DNS, by the steps that each gets
	// through; and cameUp, that a way came up in the round, to be stopped after its first packets.
	going  map[*phase.Phases]*goingTry
	cameUp bool
	// every are the tries under way of whatever kind, and heard, who answered those that are
	// over; reached and unreached, by the road, that a connection was made in one of them, and
	// that none was (nothing.go).
	every              map[*phase.Phases]struct{}
	heard              phase.Whom
	reached, unreached map[road]bool
	// untold are the tries that came to nothing in it, whose servers are to be told of them
	// where it was not one of silence; sorted, that this is seen to (sortOut).
	untold []untoldTry
	sorted bool
	// few are the kinds and forms of those that came up and were stopped after few packets,
	// with what a decoy ahead of them showed; and nameless, that one of them had no name of its
	// own to be seen; oneMore, if set, is called as one more is noted, or is made again behind
	// another name (goshort.go).
	few      map[string]bool
	nameless bool
	oneMore  func()
	// little are the chains that came up over short connections and brought too little (errShortsToo).
	little []int
}

// formTry is a try of a way that begins in one of the forms: to what server, by
// which road and where to, over which kind of session, in what form, and, while it is
// under way, when it began, what steps it got through, whether its own name is to be
// seen, and whether it came up and it is yet to be told if it carries.
type formTry struct {
	peer, kind, form string
	by               road
	to               string
	began            time.Time
	steps            *phase.Phases
	shows, untold    bool
}

// goingTry is a try under way: of which chain; again, that it is one behind a decoy that was
// stopped after its first packets, and is made again behind another name; and stop, while its way
// is being made, calls that off.
type goingTry struct {
	index int
	again bool
	stop  context.CancelCauseFunc
}

func formTryOf(c config.Chain) formTry {
	return formTry{peer: c.Peer(), by: roadOf(c), to: c.Server(), kind: c.Session.Type, form: formOf(c)}
}

// beside reports whether t is the same try as o but for the kind of session.
func (t formTry) beside(o formTry) bool {
	return t.peer == o.peer && t.by == o.by && t.form == o.form && t.kind != o.kind
}

type wayAnswered struct {
	index int
	at    time.Time
}

type silentWay struct {
	index int
	ch    *chain.Chain
	p     proof
}

func newRound() *round {
	return &round{begun: map[int]time.Time{}, suspects: map[road]bool{}, mute: map[string]bool{}, under: map[int]formTry{}, going: map[*phase.Phases]*goingTry{},
		every: map[*phase.Phases]struct{}{}, reached: map[road]bool{}, unreached: map[road]bool{}}
}

// answers notes that chain index answered now.
func (r *round) answers(index int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answered = append(r.answered, wayAnswered{index, time.Now()})
}

// came notes that chain index came up, by the first name it showed.
func (r *round) came(index int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.under[index]; ok {
		t.untold = true
		r.under[index] = t
	}
}

// connected notes how chain index connected.
func (r *round) connected(index int, a attempt) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tries == nil {
		r.tries = map[int]attempt{}
	}
	r.tries[index] = a
}

// how is how chain index connected.
func (r *round) how(index int) attempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tries[index]
}

// didConnect reports whether chain index connected, in a turn of it.
func (r *round) didConnect(index int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.tries[index]
	return ok
}

// suspected reports whether a way by the road by may have been stopped for the name it
// showed, or stands still as if it were.
func (r *round) suspected(by road) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.under {
		if t.by == by && t.shows && standsStill(t.steps) {
			return true
		}
	}
	return r.suspects[by]
}

// begins notes that a try of chain index, c, does, and gets through steps; and
// what it returns, that it ended.
func (r *round) begins(index int, c config.Chain, steps *phase.Phases) (ended func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.begun[index] = time.Now()
	r.every[steps] = struct{}{}
	if !c.OverDNS() {
		r.going[steps] = &goingTry{index: index}
	}
	if roadOf(c) != none {
		t := formTryOf(c)
		t.began, t.steps, t.shows = time.Now(), steps, showsItself(c)
		r.under[index] = t
	}
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.under, index)
		delete(r.going, steps)
		r.endedLocked(c, steps)
	}
}

// renamed notes that chain index, behind a decoy, was stopped, and is made again behind
// another name.
func (r *round) renamed(index int) {
	r.mu.Lock()
	for _, t := range r.going {
		t.again = t.again || t.index == index
	}
	r.mu.Unlock()
	if r.oneMore != nil {
		r.oneMore()
	}
}

// namesLeft reports whether the round has nothing left to try but such names: each of tries,
// chains by their index, was begun, and those that are under way are made again so.
func (r *round) namesLeft(tries []int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.going {
		if !t.again {
			return false
		}
	}
	return len(r.going) > 0 && !slices.ContainsFunc(tries, func(i int) bool { return r.begun[i].IsZero() })
}

// didBegin reports whether chain index was tried.
func (r *round) didBegin(index int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.begun[index]
	return ok
}

// stopped notes that a way of c may have been stopped by the network as it began, if
// it is one that begins in these forms: cut, or else silent.
func (r *round) stopped(c config.Chain, cut bool) {
	by := roadOf(c)
	if by == none {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t := formTryOf(c)
	r.suspects[by] = r.suspects[by] || showsItself(c)
	r.gone = append(r.gone, t)
	if by == straight && !cut {
		r.mute[t.to] = true
	}
}

// silentAfter notes that chain index, c, came up, and that nothing more comes on it
// after its first packets; told, that this is certain, and not suspected alone.
func (r *round) silentAfter(index int, c config.Chain, told bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if form := formOf(c); throughCDN(c) && (form == config.FormDecoy || form == config.FormOOB) {
		r.hidden = true
	}
	if t, ok := r.under[index]; ok && told {
		t.untold = false
		r.under[index] = t
	}
}

// late reports whether c is for the end of the round. Through a CDN one in two pieces
// is, where another whose own name was hidden, behind another or by an urgent byte,
// was stopped once it was up: it is not for their names that ways are stopped there
// then, and one more way of hiding it would only keep the others waiting. Straight to
// a server any but whole is, where one to its address went silent: the CDN's address
// is that of many, and what is stopped there goes by the name; a server's own may be
// what is stopped. One that was cut, by a reset or a page of the filter's own, says
// that it is not.
func (r *round) late(c config.Chain) bool {
	by := roadOf(c)
	if by == none {
		return false
	}
	t := formTryOf(c)
	r.mu.Lock()
	defer r.mu.Unlock()
	if by == byCDN {
		return r.hidden && hellos.InTwo(t.form)
	}
	if t.form == config.FormWhole {
		return false
	}
	if r.mute[t.to] {
		return true
	}
	for _, o := range r.under {
		if o.by == straight && o.to == t.to && standsStill(o.steps) {
			return true
		}
	}
	return false
}

// stoppedBeside reports whether the form of c came to nothing in the round over
// another kind of session with the server by the same road, or stands still there as
// if it had: what stops the one mostly stops the other.
func (r *round) stoppedBeside(c config.Chain) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.gone) == 0 && len(r.under) == 0 {
		return false
	}
	t := formTryOf(c)
	if slices.ContainsFunc(r.gone, t.beside) {
		return true
	}
	for _, o := range r.under {
		if t.beside(o) && standsStill(o.steps) {
			return true
		}
	}
	return false
}

// decoyWithin reports whether a try behind a decoy by the road by is under way that
// began within d, or is up by its first name and yet to be told if it carries.
func (r *round) decoyWithin(by road, d time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.under {
		if t.by == by && t.form == config.FormDecoy && (t.untold || time.Since(t.began) < d) {
			return true
		}
	}
	return false
}

// went notes that chain index, ch, went silent; ch is closed at once where
// the round is over.
func (r *round) went(index int, ch *chain.Chain, p proof) {
	r.mu.Lock()
	if r.over {
		r.mu.Unlock()
		go ch.Close()
		return
	}
	r.silent, r.cameUp = append(r.silent, silentWay{index, ch, p}), true
	r.mu.Unlock()
	if r.oneMore != nil {
		r.oneMore()
	}
}

// end ends the round, and returns how chain index connected, if it did, and
// the silent ways.
func (r *round) end(index int) (attempt, []silentWay) {
	r.mu.Lock()
	defer r.mu.Unlock()
	silent := r.silent
	r.over, r.silent = true, nil
	return r.tries[index], silent
}

// broughtLittle notes that chain i came up over short connections, and brought too little;
// littles are those that did.
func (r *round) broughtLittle(i int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.little = append(r.little, i)
}

func (r *round) littles() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.little)
}

// besides reports whether another chain than index answered later than a
// second after heard.
func (r *round) besides(index int, heard time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.answered {
		if a.index != index && a.at.After(heard.Add(time.Second)) {
			return true
		}
	}
	return false
}

// settle tells, of the ways of a round that went silent, which the network
// stopped: those silent still, as long again, once another answered; and
// closes them. Where none answered the line may have stalled: nothing is
// counted against them.
func (e *Engine) settle(ctx context.Context, s *session, network string, r *round, silent []silentWay) {
	for _, w := range silent {
		s.work.Go(func() {
			defer w.ch.Close()
			if ctx.Err() != nil || !r.besides(w.index, w.p.heard) {
				return
			}
			own, ok := ownOf(w.ch)
			if !silentSince(ctx, w.ch, w.p.heard) || w.p.slept() {
				return
			}
			if !ok {
				own = transport.OwnWay{Begun: w.p.begun, Made: w.p.heard.Add(-w.p.lived), Heard: w.p.heard, Received: w.p.came, Count: w.p.count, Shown: shownOf(w.ch)}
			}
			c := s.held().Chains[w.index]
			e.log.Info("the network stopped a way after its first packets while another answered", append([]any{"chain", c.Stages()}, w.p.attrs()...)...)
			e.wayStopped(s, network, c, own)
		})
	}
}
