// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/relay"
)

// The link of a way over DNS may say where its server is, for it to be asked itself, on port
// 53, beside the resolvers (carrier.ItselfConfig). The engine asks it as it asks whether the
// way's own resolvers reach the server, before others are searched for; remembers for each
// network over what it answered, or that it did not, and then has it left alone there for a
// while; and tells the server, as of a way of its own, whether it answered.

// itselfKey is what came of it on a network is remembered under, before the chain's digest.
const itselfKey = "it "

// itselfNote is what is remembered: over what the server answered, or how often in a row it
// did not, and when that was.
type itselfNote struct {
	over  string
	fails int
	at    time.Time
}

func (n itselfNote) String() string {
	what := n.over
	if what == "" {
		what = strconv.Itoa(n.fails)
	}
	return what + "@" + strconv.FormatInt(n.at.Unix(), 10)
}

func parseItselfNote(s string) (n itselfNote, ok bool) {
	what, at, ok := strings.Cut(s, "@")
	if !ok {
		return n, false
	}
	sec, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return n, false
	}
	n.at = time.Unix(sec, 0)
	if what == "udp" || what == "tcp" {
		n.over = what
		return n, true
	}
	n.fails, err = strconv.Atoi(what)
	return n, err == nil && n.fails > 0
}

// until is until when the server is not asked itself where it did not answer.
func (n itselfNote) until() time.Time {
	if n.over != "" || n.fails == 0 {
		return time.Time{}
	}
	return n.at.Add(carrier.ItselfAgain[min(n.fails, len(carrier.ItselfAgain))-1])
}

// recallItself returns what is remembered of asking the server of a chain (by its digest) of
// a profile itself on a network.
func (e *Engine) recallItself(profile, network, digest string) itselfNote {
	if m := e.foundMemory(); m != nil && network != "" {
		for _, entry := range m.RecallFound(profile, network, itselfKey+digest) {
			if n, ok := parseItselfNote(entry); ok {
				return n
			}
		}
	}
	return itselfNote{}
}

// rememberItself notes what came of it now. One that did answer, and then fell silent, is
// remembered as it was: it is asked again with the next connection.
func (e *Engine) rememberItself(profile, network, digest string, st carrier.ItselfStats) {
	m := e.foundMemory()
	if m == nil || network == "" || !st.Opened && st.Fails == 0 {
		return
	}
	n := itselfNote{over: st.Over, at: time.Now()}
	if !st.Opened {
		n = itselfNote{fails: st.Fails, at: st.At}
	}
	before := e.recallItself(profile, network, digest)
	if before.over == n.over && before.fails == n.fails && n.at.Sub(before.at) < time.Hour {
		return
	}
	if err := m.RememberFound(profile, network, itselfKey+digest, []string{n.String()}); err != nil {
		e.log.Debug("what came of asking the tunnel's server itself could not be noted", "err", err)
	}
}

// itselfAnswer is what came of asking the server itself before a way is made: whether it
// answered, and what is known of it since.
type itselfAnswer struct {
	open bool
	its  carrier.ItselfConfig
}

// reached reports whether one of the resolvers of a chain over DNS reaches the tunnel's
// server, or that answers itself, whichever is known first; and what is known of the server
// itself since. It is not asked where it is not to be yet (its.Until).
func (e *Engine) reached(ctx context.Context, s *session, c config.Chain, network string, t discover.Tunnel, resolvers []string, its carrier.ItselfConfig) (bool, carrier.ItselfConfig) {
	ctx, stop := context.WithTimeout(ctx, reachTimeout)
	defer stop()
	itself := make(<-chan itselfAnswer)
	left := 1
	if its.Addr.IsValid() && its.Until.IsZero() {
		itself = e.askItself(ctx, s, c, network, t, its)
		left++
	}
	through := make(chan bool, 1)
	go func() { through <- discover.Reaches(ctx, t, resolvers, reachTimeout) }()
	for ; left > 0; left-- {
		select {
		case ok := <-through:
			if ok {
				return true, its
			}
		case a := <-itself:
			if a.open {
				return true, a.its
			}
		}
	}
	return false, its
}

// askItself asks the server of chain c itself, until it answers, is given up, or ctx is
// done; and has it remembered, and the server told, what came of it.
func (e *Engine) askItself(ctx context.Context, s *session, c config.Chain, network string, t discover.Tunnel, its carrier.ItselfConfig) <-chan itselfAnswer {
	done := make(chan itselfAnswer, 1)
	go func() {
		st := discover.AskItself(ctx, t, its)
		if st.Open {
			its.Over, its.Until, its.Fails = st.Over, time.Time{}, 0
			e.itselfFared(s, c, network, st)
		} else if st.Asked && ctx.Err() != context.Canceled {
			// Told, but not remembered: it may be that nothing goes through here now.
			if st.Why == "" {
				st.Why = carrier.ItselfSilent
			}
			e.tellItself(s, c, network, st)
		}
		done <- itselfAnswer{st.Open, its}
	}()
	return done
}

// itselfFared takes what came of asking the server of chain c itself on network: it is
// remembered, and the server told.
func (e *Engine) itselfFared(s *session, c config.Chain, network string, st carrier.ItselfStats) {
	if st.Opened || st.Why != "" {
		e.rememberItself(s.held().ID, network, c.Digest(), st)
		e.tellItself(s, c, network, st)
	}
}

// tellItself has the server of chain c told whether it answered itself on network: once in a
// session that it did not, and once that it did.
func (e *Engine) tellItself(s *session, c config.Chain, network string, st carrier.ItselfStats) {
	if s.settings.NoReport || c.Peer() == "" {
		return
	}
	key := network + "\x00" + c.Digest()
	e.mu.Lock()
	did, told := s.itselfTold[key]
	if told && (did || !st.Opened) {
		e.mu.Unlock()
		return
	}
	if s.itselfTold == nil {
		s.itselfTold = map[string]bool{}
	}
	s.itselfTold[key] = st.Opened
	e.mu.Unlock()
	try := relay.Try{Way: "dns", Form: config.FormDirect, Port: carrier.ItselfPort, OK: st.Opened}
	switch {
	case st.Opened:
		try.MS = int(st.Took.Milliseconds())
	case st.Why == carrier.ItselfRefused:
		try.Why = "refused"
	case st.Why == carrier.ItselfOther:
		try.Why = "dns" // a resolver answered in its place
	default:
		try.Why = "timeout"
	}
	e.keepTold(c, network, try)
	s.tellSoon(false)
}
