// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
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
	// dnsWeakBelow is how few services (carrier.ServiceOf) answer for a
	// chain when more are looked for, while it runs: at most every
	// dnsSearchEvery, each candidate at most once in dnsTriedFor, and
	// until dnsEnough answer.
	dnsWeakBelow   = 3
	dnsEnough      = 6
	dnsSearchEvery = 2 * time.Minute
	dnsTriedFor    = time.Hour
	// recordsKey is what the record types learned for a chain's
	// resolvers are remembered under, before the chain's digest; at
	// most maxRecordHints of them, those not in TXT, which is where a
	// resolver starts anyway. bansKey is what was found of the services'
	// limits.
	recordsKey     = "rt "
	maxRecordHints = 24
	bansKey        = "br "
)

// builtDNS is the DNS carrier of a chain that was built.
type builtDNS struct {
	s       *session
	gen     uint64
	index   int
	profile string
	network string
	digest  string
	tunnel  discover.Tunnel
	dns     *carrier.DNS
}

// place is the chain's index in its profile as it is now, -1 where the
// profile no longer has it.
func (b *builtDNS) place() int { return slices.Index(b.s.held().order, b.index) }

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
		whole := s.held().Chains[i]
		e.mu.Lock()
		e.dns = slices.DeleteFunc(e.dns, func(b *builtDNS) bool { return b.gen != e.current || len(b.dns.Stats()) == 0 })
		e.dns = append(e.dns, &builtDNS{s: s, gen: s.gen, index: i, profile: s.held().ID, network: network, digest: whole.Digest(), tunnel: t, dns: d})
		e.mu.Unlock()
		d.TellItself(func(st carrier.ItselfStats) { e.itselfFared(s, whole, network, st) })
		if st, ok := d.Itself(); ok {
			e.itselfFared(s, whole, network, st) // what came of it as it was made
		}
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
	// Service is the operator it belongs to: google, cloudflare, quad9,
	// local (the network's own) or its address; its resolvers share one
	// budget (Rate). Banned is that the service stopped answering while
	// others answered, as a ban looks, and is left alone until
	// BannedUntil (Unix seconds).
	Service     string `json:"service,omitempty"`
	Banned      bool   `json:"banned,omitempty"`
	BannedUntil int64  `json:"banned_until,omitempty"`
	// Itself is that it is no resolver but the tunnel's server, asked itself:
	// Address is empty then, and Over says over what it answers ("udp", "tcp").
	Itself bool   `json:"itself,omitempty"`
	Over   string `json:"over,omitempty"`
}

// Resolvers returns the resolvers of the chains over DNS that are
// connected, by chain, each chain's busiest first; ahead of them its server,
// where that was asked itself.
func (e *Engine) Resolvers() []ResolverStatus {
	out := []ResolverStatus{}
	for _, b := range e.activeDNS() {
		stats := b.dns.Stats()
		var total uint64
		for _, st := range stats {
			total += st.Sent
		}
		if its, ok := b.dns.Itself(); ok && its.Asked {
			total += its.Sent
			r := ResolverStatus{Chain: b.place(), Itself: true, Over: its.Over, RTTMS: its.RTT.Milliseconds(), Alive: its.Open, Sent: its.Sent, Answered: its.Answered}
			if total > 0 {
				r.Share = float64(its.Sent) / float64(total)
			}
			out = append(out, r)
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
				Chain: b.place(), Address: st.Endpoint.String(), Record: st.Record, RTTMS: st.RTT.Milliseconds(),
				Loss: st.Loss, Rate: st.Rate, Alive: st.Alive && !st.Off, Off: st.Off, Sent: st.Sent, Answered: st.Answered,
				Service: st.Service, Banned: st.Banned,
			}
			if st.Banned {
				r.BannedUntil = st.BannedUntil.Unix()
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

// noteRecords remembers, for the chains over DNS of a session, whether
// their links are still open or not, what was found of their services'
// limits, and, for those in auto, the record type each resolver that
// answered is asked in.
func (e *Engine) noteRecords(s *session) {
	e.mu.Lock()
	all := slices.Clone(e.dns)
	e.mu.Unlock()
	for _, b := range all {
		if b.gen != s.gen {
			continue
		}
		e.rememberBans(b.profile, b.network, b.digest, b.dns.Bans())
		if b.tunnel.Auto {
			e.rememberRecords(b.profile, b.network, b.digest, b.dns.Records())
		}
	}
}

// recallBans returns what was found of the limits of the services of a
// chain (by its digest) of a profile on a network, within
// carrier.BanStale: by service, as carrier.BanNote.String writes it.
func (e *Engine) recallBans(profile, network, digest string) map[string]string {
	m := e.foundMemory()
	if m == nil {
		return nil
	}
	out := map[string]string{}
	for _, entry := range m.RecallFound(profile, network, bansKey+digest) {
		service, note, ok := strings.Cut(entry, "=")
		if !ok || service == "" {
			continue
		}
		if n, err := carrier.ParseBanNote(note); err == nil && time.Since(n.At) <= carrier.BanStale {
			out[service] = note
		}
	}
	return out
}

// rememberBans notes what was found of the limits of the services of a
// chain on a network, with what was before for others; what is older than
// carrier.BanStale is forgotten.
func (e *Engine) rememberBans(profile, network, digest string, bans map[string]string) {
	m := e.foundMemory()
	if m == nil || network == "" || len(bans) == 0 {
		return
	}
	before := e.recallBans(profile, network, digest)
	all := maps.Clone(before)
	if all == nil {
		all = map[string]string{}
	}
	for service, note := range bans {
		if n, err := carrier.ParseBanNote(note); err == nil && time.Since(n.At) <= carrier.BanStale {
			all[service] = note
		}
	}
	if maps.Equal(all, before) {
		return
	}
	var entries []string
	for service, note := range all {
		entries = append(entries, service+"="+note)
	}
	slices.Sort(entries)
	if err := m.RememberFound(profile, network, bansKey+digest, entries); err != nil {
		e.log.Debug("what was found of the services' limits could not be noted", "err", err)
	}
}

// moreResolvers looks for more resolvers for each chain over DNS that is
// connected and has resolvers of too few services that answer (fewer than
// dnsWeakBelow), and adds those it finds to the chain as it runs, until
// dnsEnough services answer. It asks only services the chain does not
// have answering or banned, a service at a time, each candidate at most
// once in dnsTriedFor; and it is made at most every dnsSearchEvery.
func (e *Engine) moreResolvers(ctx context.Context, s *session) {
	if !s.settings.Discovery.Enabled {
		return
	}
	system := carrier.SystemSet(e.systemResolvers())
	for _, b := range e.activeDNS() {
		if its, ok := b.dns.Itself(); ok && its.Open {
			continue // its server answers itself, and no more are needed
		}
		stats := b.dns.Stats()
		answering, banned := map[string]bool{}, map[string]bool{}
		have := slices.Clone(s.settings.DNSTunnel.Off)
		for _, st := range stats {
			switch {
			case st.Banned:
				banned[st.Service] = true
			case st.Alive && !st.Off:
				answering[st.Service] = true
			}
			have = append(have, st.Endpoint.String())
		}
		if len(answering) >= dnsWeakBelow {
			continue
		}
		key := b.profile + "\x00" + b.network + "\x00" + b.digest
		if !e.searches.may(key, dnsSearchEvery) {
			continue
		}
		all, err := discover.Candidates(append([]string{discover.ListOwn}, s.settings.Discovery.Lists...), e.systemResolvers, have,
			discover.Without(s.settings.DNSTunnel.Resolvers, s.settings.DNSTunnel.Off)...)
		if err != nil {
			continue
		}
		candidates := e.dnsTried.candidates(key, all, answering, banned, system)
		if len(candidates) == 0 {
			continue
		}
		e.log.Info("resolvers of few services answer for the chain: looking for others", "chain", b.index, "answering", len(answering),
			"banned", len(banned), "candidates", len(candidates))
		sctx, cancel := context.WithTimeout(ctx, e.searchTimeout)
		want := dnsEnough - len(answering)
		found := discover.Find(sctx, b.tunnel, candidates, discover.Options{
			Want: want, System: system, Settle: searchSettle,
			Tried: func(c carrier.Endpoint) { e.dnsTried.note(key, c) },
		})
		found = discover.TopServices(found, want, system)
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
		e.log.Info("found resolvers of more services that carry the tunnel; they are asked too", "chain", b.index, "added", len(added),
			"services", discover.Services(found, system))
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

// triedResolvers keeps when each candidate was last asked by a search for
// more resolvers, by chain: one is not asked again within dnsTriedFor.
type triedResolvers struct {
	mu sync.Mutex
	at map[string]map[carrier.Endpoint]time.Time
}

// candidates returns, of all, those a search for more resolvers of the
// chain key asks: none of a service that answers for it or is banned, and
// none it asked within dnsTriedFor.
func (t *triedResolvers) candidates(key string, all []carrier.Endpoint, answering, banned map[string]bool, system func(netip.Addr) bool) []carrier.Endpoint {
	var out []carrier.Endpoint
	for _, c := range all {
		svc := carrier.ServiceOf(c, system)
		if !answering[svc] && !banned[svc] && !t.recently(key, c) {
			out = append(out, c)
		}
	}
	return out
}

// recently reports whether c was asked for key within dnsTriedFor.
func (t *triedResolvers) recently(key string, c carrier.Endpoint) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	at, ok := t.at[key][c]
	return ok && time.Since(at) < dnsTriedFor
}

// note notes that c was asked for key now.
func (t *triedResolvers) note(key string, c carrier.Endpoint) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.at == nil {
		t.at = map[string]map[carrier.Endpoint]time.Time{}
	}
	m := t.at[key]
	if m == nil {
		m = map[carrier.Endpoint]time.Time{}
		t.at[key] = m
	}
	now := time.Now()
	for e, at := range m {
		if now.Sub(at) >= dnsTriedFor {
			delete(m, e)
		}
	}
	m[c] = now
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
