// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
)

// The resolvers of the chains over DNS that are connected: while they
// carry the tunnel, the engine notes the record type each answers in, for
// the network, and when too few of a chain's still answer, it looks for
// more and adds them to the chain as it runs.

const (
	// dnsKeepEvery is how often the resolvers of the chains connected
	// are looked at.
	dnsKeepEvery = 30 * time.Second
	// dnsWeakBelow is how few answering resolvers a chain has when more
	// are looked for.
	dnsWeakBelow = 2
	// recordsKey is what the record types learned for a chain's
	// resolvers are remembered under, before the chain's digest; at
	// most maxRecordHints of them, those not in TXT, which is where a
	// resolver starts anyway.
	recordsKey     = "rt "
	maxRecordHints = 8
)

// builtDNS is the DNS carrier of a chain that was built.
type builtDNS struct {
	gen     uint64
	index   int
	profile string
	network string
	digest  string
	tunnel  discover.Tunnel
	dns     *carrier.DNS
}

// noteDNS notes the DNS carrier of chain i of a session, built as c on
// network, if it has one.
func (e *Engine) noteDNS(s *session, i int, c config.Chain, ch *chain.Chain, network string) {
	t, err := discover.TunnelOf(c)
	if err != nil {
		return
	}
	for _, st := range ch.Stages() {
		d, ok := st.(*carrier.DNS)
		if !ok {
			continue
		}
		e.mu.Lock()
		e.dns = slices.DeleteFunc(e.dns, func(b *builtDNS) bool { return b.gen != e.current || len(b.dns.Stats()) == 0 })
		e.dns = append(e.dns, &builtDNS{gen: s.gen, index: i, profile: s.profile.ID, network: network, digest: s.profile.Chains[i].Digest(), tunnel: t, dns: d})
		e.mu.Unlock()
		return
	}
}

// activeDNS returns the DNS carriers of the current session whose links
// are open.
func (e *Engine) activeDNS() []*builtDNS {
	e.mu.Lock()
	all := slices.Clone(e.dns)
	current := e.current
	e.mu.Unlock()
	var out []*builtDNS
	for _, b := range all {
		if b.gen == current && len(b.dns.Stats()) > 0 {
			out = append(out, b)
		}
	}
	return out
}

// ResolverStatus is one resolver of a chain over DNS that is connected.
type ResolverStatus struct {
	// Chain is the chain's index in its profile.
	Chain   int    `json:"chain"`
	Address string `json:"address"`
	// Record is the type of record it is asked in: txt, aaaa or a.
	Record string `json:"record,omitempty"`
	// RTTMS is its round trip, smoothed, in milliseconds; 0 until it
	// has answered.
	RTTMS int64 `json:"rtt_ms"`
	// Loss is the share of queries it did not answer, smoothed.
	Loss float64 `json:"loss"`
	// Share is its share of the chain's queries so far.
	Share float64 `json:"share"`
	// Rate is the queries a second it was found to take.
	Rate float64 `json:"rate,omitempty"`
	// Alive is that it is asked; it is set aside a while when it does not
	// answer.
	Alive bool `json:"alive"`
	// Off is that the user left it out.
	Off      bool   `json:"off,omitempty"`
	Sent     uint64 `json:"sent"`
	Answered uint64 `json:"answered"`
}

// Resolvers returns the resolvers of the chains over DNS that are
// connected, by chain, each chain's busiest first.
func (e *Engine) Resolvers() []ResolverStatus {
	out := []ResolverStatus{}
	for _, b := range e.activeDNS() {
		stats := b.dns.Stats()
		var total uint64
		for _, st := range stats {
			total += st.Sent
		}
		slices.SortStableFunc(stats, func(x, y carrier.ResolverStats) int {
			switch {
			case x.Sent > y.Sent:
				return -1
			case x.Sent < y.Sent:
				return 1
			}
			return 0
		})
		for _, st := range stats {
			r := ResolverStatus{
				Chain: b.index, Address: st.Endpoint.String(), Record: st.Record, RTTMS: st.RTT.Milliseconds(),
				Loss: st.Loss, Rate: st.Rate, Alive: st.Alive && !st.Off, Off: st.Off, Sent: st.Sent, Answered: st.Answered,
			}
			if total > 0 {
				r.Share = float64(st.Sent) / float64(total)
			}
			out = append(out, r)
		}
	}
	return out
}

// ApplyDNSTunnel gives the chains over DNS that are connected what of the
// settings can change while they run: the resolvers left out, and the
// user's own, which are added to them. The rest takes effect with the next
// connection.
func (e *Engine) ApplyDNSTunnel(dt config.DNSTunnelSettings) {
	for _, b := range e.activeDNS() {
		if err := b.dns.SetOff(dt.Off); err != nil {
			e.log.Debug("the resolvers left out could not be set", "err", err)
		}
		if len(dt.Resolvers) == 0 {
			continue
		}
		added, err := b.dns.Add(discover.Without(dt.Resolvers, dt.Off), nil)
		if err != nil {
			e.log.Debug("the user's resolvers could not be added", "err", err)
		} else if len(added) > 0 {
			e.log.Info("the user's resolvers are asked too", "chain", b.index, "added", len(added))
		}
	}
}

// keepDNS looks at the resolvers of the chains over DNS that are connected
// every dnsKeepEvery until ctx is done: it notes the record types they
// answer in, and looks for more where too few answer.
func (e *Engine) keepDNS(ctx context.Context, s *session) {
	defer s.work.Done()
	every := e.dnsKeepEvery
	if every <= 0 {
		every = dnsKeepEvery
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			e.noteRecords(s)
			return
		case <-tick.C:
		}
		e.noteRecords(s)
		e.moreResolvers(ctx, s)
	}
}

// noteRecords remembers the record type each resolver that answered is
// asked in, for the chains over DNS in auto of a session, whether their
// links are still open or not.
func (e *Engine) noteRecords(s *session) {
	e.mu.Lock()
	all := slices.Clone(e.dns)
	e.mu.Unlock()
	for _, b := range all {
		if b.gen == s.gen && b.tunnel.Auto {
			e.rememberRecords(b.profile, b.network, b.digest, b.dns.Records())
		}
	}
}

// moreResolvers looks for more resolvers for each chain over DNS that is
// connected and has too few that answer, and adds those it finds to the
// chain as it runs. It is a search like the one made when a chain's own do
// not reach its server, and shares its limits.
func (e *Engine) moreResolvers(ctx context.Context, s *session) {
	if !s.settings.Discovery.Enabled {
		return
	}
	for _, b := range e.activeDNS() {
		stats := b.dns.Stats()
		answering := 0
		have := slices.Clone(s.settings.DNSTunnel.Off)
		for _, st := range stats {
			if st.Alive && !st.Off {
				answering++
			}
			have = append(have, st.Endpoint.String())
		}
		if answering >= dnsWeakBelow {
			continue
		}
		if !e.searches.may(b.profile+"\x00"+b.network+"\x00"+b.digest, e.searchEvery) {
			continue
		}
		candidates, err := discover.Candidates(s.settings.Discovery.Lists, e.systemResolvers, have)
		if err != nil || len(candidates) == 0 {
			continue
		}
		e.log.Info("few of the chain's resolvers answer: looking for more", "chain", b.index, "answering", answering)
		sctx, cancel := context.WithTimeout(ctx, e.searchTimeout)
		found := discover.Find(sctx, b.tunnel, candidates, discover.Options{Settle: searchSettle})
		cancel()
		if ctx.Err() != nil {
			return
		}
		if len(found) == 0 {
			e.log.Info("no more resolvers were found that carry the tunnel", "chain", b.index)
			continue
		}
		hints := discover.RecordHints(found)
		added, err := b.dns.Add(discover.Strings(found), hints)
		if err != nil {
			continue
		}
		e.log.Info("found more resolvers that carry the tunnel; they are asked too", "chain", b.index, "added", len(added))
		if m := e.foundMemory(); m != nil {
			all := discover.Merge(discover.Strings(found), m.RecallFound(b.profile, b.network, b.digest))
			if err := m.RememberFound(b.profile, b.network, b.digest, all); err != nil {
				e.log.Debug("the resolvers found could not be noted", "err", err)
			}
		}
		if b.tunnel.Auto {
			e.rememberRecords(b.profile, b.network, b.digest, hints)
		}
	}
}

// recallRecords returns the record types learned for the resolvers of a
// chain (by its digest) of a profile on a network.
func (e *Engine) recallRecords(profile, network, digest string) map[string]string {
	m := e.foundMemory()
	if m == nil {
		return nil
	}
	hints := map[string]string{}
	for _, entry := range m.RecallFound(profile, network, recordsKey+digest) {
		if resolver, record, ok := strings.Cut(entry, "="); ok && resolver != "" && record != "" {
			hints[resolver] = record
		}
	}
	return hints
}

// rememberRecords notes the record types learned for resolvers of a chain,
// with those learned before for others. A resolver learned to carry TXT
// is forgotten: that is where it starts.
func (e *Engine) rememberRecords(profile, network, digest string, learned map[string]string) {
	m := e.foundMemory()
	if m == nil || network == "" || len(learned) == 0 {
		return
	}
	before := e.recallRecords(profile, network, digest)
	var entries []string
	seen := map[string]bool{}
	add := func(hints map[string]string) {
		keys := make([]string, 0, len(hints))
		for k := range hints {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, resolver := range keys {
			if seen[resolver] {
				continue
			}
			seen[resolver] = true
			if record := hints[resolver]; record != "txt" && len(entries) < maxRecordHints {
				entries = append(entries, resolver+"="+record)
			}
		}
	}
	add(learned)
	add(before)
	if sorted := slices.Sorted(slices.Values(entries)); slices.Equal(sorted, recordEntries(before)) {
		return
	}
	if len(entries) == 0 {
		// Nothing to start anywhere but in TXT: what was noted is
		// replaced by an entry no resolver matches.
		entries = []string{"="}
	}
	if err := m.RememberFound(profile, network, recordsKey+digest, entries); err != nil {
		e.log.Debug("the record types learned could not be noted", "err", err)
	}
}

// recordEntries is hints as rememberRecords writes them, in order.
func recordEntries(hints map[string]string) []string {
	var out []string
	for k, v := range hints {
		if v != "txt" {
			out = append(out, k+"="+v)
		}
	}
	slices.Sort(out)
	return out
}
