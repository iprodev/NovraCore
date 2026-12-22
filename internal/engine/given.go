// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// The ways a server gives. Once connected to a Novra server, the engine
// asks it, through the connection that is up, whether the ways the profile
// has to it are those it has now (config.WaysTag), and takes up what it
// answers: a link imported once does not grow old, and one that came from a
// page is fresh too where the page cannot be reached. It asks at every
// connect and move, and every givenEvery.
//
// What is the user's stays: a way turned off is off, and an order they made
// is kept (config.Profile.Renewed). Only the ways to the server asked are
// its to change. A way it no longer gives is kept, last, until the session
// is on one that it does give: until then none of those is known to
// connect. The next connection tries those first.
//
// The session goes on with the ways it has now: its chains keep their
// indexes, those the profile no longer has are off, and new ones come after
// (held). What is connected stays so.

// WaysMemory keeps the ways of the profiles as they are given now. The
// store is one.
type WaysMemory interface {
	// RenewProfile takes up a profile's ways, and says whether it is not
	// what it was; name is its new name, "" to keep the one it has.
	RenewProfile(id, name string, r config.Renewal) (config.Profile, bool, error)
}

// giver is a stage that can ask its server for the user's link: the relay
// exit.
type giver interface {
	Ways(ctx context.Context, tag []byte) (string, error)
}

const givenTimeout = 30 * time.Second

// givenEvery is how often a server is asked again while connected to it,
// and givenAgain how soon where it could not be.
var givenEvery, givenAgain = 6 * time.Hour, 10 * time.Minute

// keepGiven asks the server of ch, built as c, for the ways of session s to
// it, now and every givenEvery, until ctx is done.
func (e *Engine) keepGiven(ctx context.Context, s *session, ch *chain.Chain, c config.Chain) {
	m, ok := e.cfg.Memory.(WaysMemory)
	if !ok || c.Peer() == "" {
		return
	}
	stages := ch.Stages()
	k := slices.IndexFunc(stages, func(st transport.Stage) bool { _, ok := st.(giver); return ok })
	if k < 0 {
		return
	}
	for {
		wait := knob(&givenEvery)
		err := e.takeGiven(ctx, s, stages[k].(giver), c, m)
		switch {
		case err == nil || ctx.Err() != nil:
		case errors.Is(err, errors.ErrUnsupported), transport.CodeOf(err) == transport.DialCommandNotSupported,
			transport.CodeOf(err) == transport.DialNotAllowed:
			return // a server older than this, or one without users
		default:
			e.log.Debug("the server's ways could not be taken up", "err", err)
			wait = knob(&givenAgain)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// takeGiven asks g once, the session being on chain c, and takes up what
// it gives.
func (e *Engine) takeGiven(ctx context.Context, s *session, g giver, c config.Chain, m WaysMemory) error {
	has, peer := s.held(), c.Peer()
	others := func(c config.Chain) bool { return c.Peer() != peer }
	actx, cancel := context.WithTimeout(ctx, givenTimeout)
	link, err := g.Ways(actx, config.WaysTag(slices.DeleteFunc(has.now(), others)))
	cancel()
	if err != nil || link == "" {
		return err
	}
	given, err := config.DecodeLink(link)
	if err != nil {
		return err
	}
	ways := slices.DeleteFunc(given.Chains, others)
	if len(ways) == 0 {
		return errors.New("the server gave no way to itself")
	}
	p, changed, err := m.RenewProfile(has.ID, "", config.Renewal{Peer: peer, Ways: ways, Works: c.Digest()})
	if err != nil {
		return err
	}
	if changed {
		e.log.Info("the server gave its ways as they are now", "profile", p.Name, "given", len(ways), "ways", len(p.Chains))
		e.TellProfile(p.ID)
	}
	return e.send(ctx, command{take: &takeCommand{gen: s.gen, profile: p}})
}

// takeCommand gives the run loop the profile as it is now.
type takeCommand struct {
	gen     uint64
	profile config.Profile
}

// held is a profile as a session has it. Its chains keep their indexes
// while the session lasts: what is known of them, and what is built, goes
// by those. order is where each of the profile's chains stands among them,
// in the profile's order; the others the profile no longer has.
type held struct {
	config.Profile
	order []int
}

// held is the profile as the session has it now.
func (s *session) held() *held {
	if h := s.has.Load(); h != nil {
		return h
	}
	return &held{}
}

// hold begins the session with p.
func (s *session) hold(p config.Profile) {
	h := &held{Profile: p, order: make([]int, len(p.Chains))}
	for i := range h.order {
		h.order[i] = i
	}
	s.has.Store(h)
}

// take has the session go on with p, the profile as it is now. The run
// loop's alone.
func (s *session) take(p config.Profile) {
	before := s.held()
	chains := slices.Clone(before.Chains)
	digests := make([]string, len(chains))
	for i := range chains {
		chains[i].Off = true
		digests[i] = chains[i].Digest()
	}
	order := make([]int, 0, len(p.Chains))
	for _, c := range p.Chains {
		i := slices.Index(digests, c.Digest())
		if i >= 0 && !slices.Contains(order, i) {
			chains[i] = c
		} else {
			i = len(chains)
			chains = append(chains, c)
		}
		order = append(order, i)
	}
	p.Chains = chains
	s.has.Store(&held{Profile: p, order: order})
}

// now are the chains the profile has now, in its order.
func (h *held) now() []config.Chain {
	out := make([]config.Chain, len(h.order))
	for k, i := range h.order {
		out[k] = h.Chains[i]
	}
	return out
}

// places are the session's indexes of the chains at places in now.
func (h *held) places(now []int) []int {
	out := make([]int, len(now))
	for k, i := range now {
		out[k] = h.order[i]
	}
	return out
}
