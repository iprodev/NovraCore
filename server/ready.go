// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"slices"

	"github.com/iprodev/novracore/internal/router"
)

// The rules that the routing of every server begins with. They are rules as any other: an
// operator moves them, changes them, and takes them away.

// NewRouting returns the routing of a new server that does with its streams what exit
// says: BitTorrent goes nowhere, nor does what is not on the internet, unless exit lets
// it, each by a rule; and all else is reached directly. A server that passes everything on
// to another reads nothing, and has none.
func NewRouting(exit Exit) *Routing {
	if exit.Mode == ModePipe {
		return nil
	}
	r := &Routing{}
	r.blockTorrents()
	if !exit.AllowPrivate {
		r.blockLocal()
	}
	return r
}

// blockLocal puts the rule that blocks what is not on the internet, the list "private" (the
// machine itself, the networks around it, and the names that are known there alone), where
// PlaceLocal says, unless there is one about all of it; and reports whether it did.
//
// The relay reaches none of those addresses itself in any case (relay.Policy). The rule is
// where that is seen, and it holds for names a proxy would be asked for too.
func (r *Routing) blockLocal() bool {
	at, lacks := PlaceLocal(r.Rules)
	if lacks {
		r.Rules = slices.Insert(slices.Clone(r.Rules), at, RoutingRule{List: []string{router.ListPrivate}, Outbound: OutboundBlock})
	}
	return lacks
}

// PlaceLocal returns where among rules one that blocks the list "private" goes: next to the
// one about BitTorrent where that is first, else first. A rule that sends some of it
// somewhere, such as an office's names to the proxy there, stays before it. lacks is false
// where there is one about all of it already, whatever that says.
func PlaceLocal(rules []RoutingRule) (at int, lacks bool) {
	if len(rules) > 0 && aboutTorrents(rules[0]) {
		at = 1
	}
	for i, rule := range rules {
		switch all, some := rule.Local(); {
		case all:
			return 0, false
		case some && rule.Outbound != OutboundBlock:
			at = i + 1
		}
	}
	return at, true
}

// giveRules gives a server that runs for the first time with one of the rules above that
// rule: on those before it was blocked with no rule that said so, or nothing was known of
// it. It is done once for each. From then on the routing is as its operator has it, and
// one who takes a rule away is without it.
func (s *Server) giveRules() {
	s.editing.Lock()
	defer s.editing.Unlock()
	next := *s.File() // but for its routing
	if next.Exit.Mode == ModePipe {
		return
	}
	routing := Routing{}
	if next.Routing != nil {
		routing = *next.Routing
	}
	had := s.book.givenRules()
	give := had
	var given []string
	if !had.Torrents {
		give.Torrents = true
		if !routing.torrentsAllowed && routing.blockTorrents() {
			given = append(given, "BitTorrent")
		}
	}
	if !had.Local && !next.Exit.AllowPrivate { // where they are allowed, it is asked again at the next start
		give.Local = true
		if routing.blockLocal() {
			given = append(given, "local addresses and names")
		}
	}
	if give == had {
		return
	}
	if len(given) > 0 {
		next.Routing = &routing
		unwritten := next.WriteFile(s.path)
		if err := s.apply(&next); err != nil {
			s.log.Warn("the routing could not be given the rules it begins with", "block", given, "err", err)
			return
		}
		if unwritten != nil { // they are given again when the server is started again
			s.log.Warn("the rules the routing begins with could not be written to the file", "block", given, "err", unwritten)
			return
		}
		for _, what := range given {
			s.log.Info("the routing blocks " + what + " by a rule now, which can be changed as any other")
		}
	}
	s.book.keepRules(give)
	s.book.save(next.statePath(s.dir)) // if it fails it is tried again soon, and said
}
