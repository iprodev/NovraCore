// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/deadline"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/resolverlists"
	"github.com/iprodev/novracore/internal/transport"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	// defaultQueryTimeout covers the server's one-second hold on a query
	// plus a slow resolver on each side of it.
	defaultQueryTimeout = 5 * time.Second
	// maxInFlight bounds outstanding queries across all resolvers; beyond
	// it, queries are dropped like packets on a full link.
	maxInFlight = 256
	// responseQueue bounds responses waiting for the reader.
	responseQueue = 256

	// A resolver is set aside once it has answered none of the queries
	// sent to it over asideAfter (or two of its round trips), at least
	// deadAfter of them: on a slow, lossy line four in a row go
	// unanswered every few seconds, and that says nothing of it. It is
	// set aside for minBackoff at first and up to maxBackoff, doubling
	// each time it fails a probe. When the time is up it gets one probe
	// query.
	deadAfter  = 4
	asideAfter = 5 * time.Second
	minBackoff = 10 * time.Second
	maxBackoff = 2 * time.Minute

	// priorRTT stands in for a resolver that has not answered yet.
	priorRTT = 500 * time.Millisecond

	// One query in exploreOneIn goes to a resolver chosen without regard
	// to its score. That is how a resolver nothing is known about yet, or
	// one that looked bad a while ago, gets the chance to prove better
	// than the ones in use.
	exploreOneIn = 32

	// Record types, where the wire lets the pool choose them. A resolver
	// whose queries in its type go unanswered typeFailAfter times in a
	// row (typeFailAfterCarried for a type it has carried: on a lossy
	// network a few in a row are lost by chance) is asked two queries of
	// no session at once, which the wire makes: one in the least roomy
	// type, one in its own. Only if the first is answered and the second
	// is not is its type what is not let through, and it is asked in the
	// next less roomy one; if both are answered the losses were chance,
	// and if neither is, the resolver, or the line, is silent: its type
	// stays. One answer in its type without the tunnel's records (a
	// censor's) counts as typeFailAfter. The roomier type is tried again,
	// with trialQueries queries of no session, once it has given
	// needFirst answers in its own, not necessarily in a row; one answer
	// is enough to go back, and when none comes, twice as many answers
	// are waited for before the next try, up to needMost. Queries of no
	// session touch no session's packets, nor the size the server makes
	// them by.
	//
	// A resolver silent for typeSilent, or three of its round trips if
	// that is longer, while typeSilentAfter queries or more went to it in
	// its type, is looked into so at once, not when they are given up: a
	// type a network stops letting through stops all that the tunnel
	// carries. With it, up to typeWith others asked in the same type and
	// not answered in it for as long, asked or not: where the network
	// stopped it for one, it did for them. Those in it that were not looked
	// into then, or could not be told of, are one after another for
	// typeFellFor after one was found so, until each has answered in it or
	// left it: with one of them taken to carry the type still, the link
	// would be kept for it. Its own type is then asked in trialQueries
	// times, or more, to lookMost, where the line loses many, and once
	// the least roomy is answered the others are waited for typeWait
	// more, or as long again as that took. The least roomy is asked in
	// twice: a server that holds a query until it has something to answer
	// answers the first as the second comes.
	typeFailAfter        = 3
	typeFailAfterCarried = 12
	typeSilent           = 2 * time.Second
	typeSilentAfter      = 4
	typeWait             = time.Second
	typeWith             = 5
	typeFellFor          = time.Minute
	trialQueries         = 3
	lookMost             = 8
	needFirst            = 20
	needMost             = 80

	// stallAfter is how long a service may be asked without answering
	// before it counts as silent for stalled, or three of its round trips
	// if that is longer; only one that answered within liveFor counts.
	stallAfter = 3 * time.Second
	liveFor    = time.Minute
	// forgiveWindow: when resolvers of most of the services were set
	// aside within it, the line was down, not they: once one answers
	// again, all of them are taken back.
	forgiveWindow = 30 * time.Second
	// paceAtMost is how long a query waits for a service's budget before
	// it is dropped.
	paceAtMost = time.Second
	// lookEvery is the least time between two looks of a kind at a resolver's
	// record type (pool.ask).
	lookEvery = 5 * time.Second
)

// resolver is one resolver and what the pool knows about it.
type resolver struct {
	endpoint Endpoint
	client   Client
	// svc is the service it belongs to, whose budget its queries take.
	svc *service

	mu       sync.Mutex
	srtt     time.Duration // smoothed RTT; 0 until the first answer
	loss     float64       // smoothed share of queries without answer
	failures int           // consecutive queries without answer
	// silentFrom is when the first of them was sent; aside that it is
	// set aside.
	silentFrom time.Time
	aside      bool
	deadUntil  time.Time
	backoff    time.Duration
	asideAt    time.Time // when it was last set aside
	sent       uint64
	answered   uint64
	cover      uint64 // cover lookups sent

	// rec is the record type it is asked in, as an index into the pool's
	// types; recFails counts the queries in it in a row that came to
	// nothing. probing is that queries of no session are out to tell
	// its type from silence. good counts its answers in its type since it
	// last moved or tried, need how many are waited for before the
	// roomier type is tried again, which trying is that it is.
	rec      int
	recFails int
	carried  uint8 // types (by index, as bits) it has carried
	probing  bool
	lookedAt time.Time // the last look at its type
	triedAt  time.Time // the last try of a roomier one
	// quietFrom is when the first query in its type was sent since the
	// last answer in it, at typedAt; quiet, how many were.
	quietFrom time.Time
	quiet     int
	typedAt   time.Time
	fell      bool // it came down to its type from a roomier one
	good      int
	need      int
	trying    bool

	// off leaves it out: the user does not want it asked.
	off bool
}

// typeFor is the record type to ask the resolver in now, for a query the
// wire asked in type asked: its own, but never roomier than asked: a wire
// that asks in a less roomy type than the roomiest (before the server has
// answered, so that the server sizes its packets for every resolver) is
// asked in that type.
func (r *resolver) typeFor(types []dnsmessage.Type, asked dnsmessage.Type) dnsmessage.Type {
	i := slices.Index(types, asked)
	if i < 0 {
		return asked
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if i > r.rec {
		return asked
	}
	return types[r.rec]
}

// missed records a query in type t that came to nothing: unanswered, or
// answered without the tunnel's records (answered). It reports whether
// that counts against the resolver's health (not a query in a type it is
// no longer asked in, nor one once its type is being looked into, nor the
// one that moves it to a less roomy type), and whether to ask the queries
// that tell its type from silence (probed).
func (r *resolver) missed(t dnsmessage.Type, types []dnsmessage.Type, answered bool, log *slog.Logger) (counts, probe bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i, last := slices.Index(types, t), len(types)-1
	switch {
	case i > r.rec:
		// Asked in a less roomy type than its own, as the wire asks
		// before the server has answered: that is the type it is
		// tried in now.
		r.rec, r.recFails, r.quietFrom, r.quiet = i, 0, time.Time{}, 0
		r.answeringLocked()
	case i != r.rec:
		return false, false
	}
	limit := typeFailAfter
	if r.carried&(1<<r.rec) != 0 {
		limit = typeFailAfterCarried
	}
	if answered {
		r.recFails += typeFailAfter
	} else {
		r.recFails++
	}
	if r.recFails < limit || r.rec == last {
		return true, false
	}
	if answered {
		// A censor's answer: the resolver is reached, its type is not
		// let through.
		r.downLocked(types, log, "answers without the tunnel")
		return false, false
	}
	if r.probing {
		return false, false
	}
	r.probing = true
	return false, true
}

// sentIn notes a query sent to the resolver in type t, at now.
func (r *resolver) sentIn(t dnsmessage.Type, types []dnsmessage.Type, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(types) < 2 || types[r.rec] != t {
		return
	}
	if r.quiet++; r.quietFrom.IsZero() {
		r.quietFrom = now
	}
}

// silentIn reports whether the resolver has been silent in its type, one it
// has carried or came down to, long enough to look into it (typeSilent),
// and marks it as being looked into.
func (r *resolver) silentIn(types []dnsmessage.Type, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.quiet < typeSilentAfter || now.Sub(r.quietFrom) < max(typeSilent, 3*r.srtt) || !r.mayLookLocked(types, now) {
		return false
	}
	r.probing = true
	return true
}

// unheardIn reports whether the resolver, asked in type index rec, has not
// answered in it for as long as one silent in it, asked meanwhile or not,
// nor since fell, if that is set, and marks it as being looked into.
func (r *resolver) unheardIn(rec int, fell time.Time, types []dnsmessage.Type, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rec != rec || now.Sub(r.typedAt) < max(typeSilent, 3*r.srtt) || !fell.IsZero() && r.typedAt.After(fell) || !r.mayLookLocked(types, now) {
		return false
	}
	r.probing = true
	return true
}

// mayLookLocked reports whether the resolver's type may be looked into
// now; r.mu is held.
func (r *resolver) mayLookLocked(types []dnsmessage.Type, now time.Time) bool {
	return !r.off && !r.aside && !r.probing && r.rec < len(types)-1 && (r.fell || r.carried&(1<<r.rec) != 0) && now.Sub(r.lookedAt) >= lookEvery
}

// probed records what came of the queries of no session asked of the
// resolver from asked on, while it was asked in type index rec: one in
// the least roomy type (least: answered with the tunnel's records), the
// others in its own (own: one was). An answer in its own type to another
// query meanwhile is as good. It reports whether the resolver is asked in
// a less roomy type from now on.
func (r *resolver) probed(rec int, asked time.Time, least, own bool, types []dnsmessage.Type, log *slog.Logger) (fell bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probing = false
	if r.rec != rec {
		return
	}
	r.recFails = 0
	if least && !own && !r.typedAt.After(asked) {
		r.carried |= 1 << (len(types) - 1)
		r.downLocked(types, log, "unanswered in it while the least roomy type is answered")
		return true
	}
	if own {
		r.typedAt = time.Now()
	}
	return false
}

// downLocked moves the resolver to the next less roomy type; r.mu is held.
func (r *resolver) downLocked(types []dnsmessage.Type, log *slog.Logger, why string) {
	r.rec++
	r.fell = true
	r.recFails, r.quietFrom, r.quiet = 0, time.Time{}, 0
	r.answeringLocked()
	r.good, r.need = 0, needFirst
	log.Info("resolver does not carry this record type; asking it in another", "resolver", r.endpoint.String(),
		"from", typeName(types[r.rec-1]), "to", typeName(types[r.rec]), "why", why)
}

// held records a query in type t that came back with the tunnel's records.
// It reports whether to try the roomier type again now (tried).
func (r *resolver) held(t dnsmessage.Type, types []dnsmessage.Type) (try bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.Index(types, t)
	switch {
	case i == r.rec:
		r.recFails = 0
		r.typedAt, r.quietFrom, r.quiet = time.Now(), time.Time{}, 0
		r.carried |= 1 << r.rec
		if r.rec > 0 && !r.trying {
			if r.need == 0 {
				r.need = needFirst
			}
			if r.good++; r.good >= r.need {
				r.good, r.trying = 0, true
				return true
			}
		}
	case i > r.rec:
		r.carried |= 1 << i
	}
	return false
}

// tried records what came of the queries of no session asked of the
// resolver in the type roomier than its own, type index rec: ok, one was
// answered with the tunnel's records.
func (r *resolver) tried(rec int, ok bool, types []dnsmessage.Type, log *slog.Logger) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.trying = false
	if r.rec != rec {
		return
	}
	if ok && r.rec > 0 {
		r.rec--
		r.recFails, r.quietFrom, r.quiet = 0, time.Time{}, 0
		r.carried |= 1 << r.rec
		r.good, r.need = 0, needFirst
		log.Info("resolver carries a roomier record type again", "resolver", r.endpoint.String(), "type", typeName(types[r.rec]))
		return
	}
	r.need = min(2*max(r.need, needFirst), needMost)
	r.good = 0
}

// carriedType reports whether the resolver has carried type t; r.mu is
// held.
func (r *resolver) carriedType(t dnsmessage.Type, types []dnsmessage.Type) bool {
	i := slices.Index(types, t)
	return i >= 0 && r.carried&(1<<i) != 0
}

// typeName is how a record type is written in settings and logs.
func typeName(t dnsmessage.Type) string {
	switch t {
	case dnsmessage.TypeTXT:
		return "txt"
	case dnsmessage.TypeAAAA:
		return "aaaa"
	case dnsmessage.TypeA:
		return "a"
	}
	return t.String()
}

// score is lower for better resolvers: round trip, inflated by loss.
func (r *resolver) score() float64 {
	rtt := r.srtt
	if rtt == 0 {
		rtt = priorRTT
	}
	return rtt.Seconds() * (1 + 4*r.loss)
}

// scoreNow is its score for the next query, by how much its service is asked now too.
func (r *resolver) scoreNow(now time.Time) float64 {
	r.mu.Lock()
	score := r.score()
	r.mu.Unlock()
	return score * r.svc.load(now)
}

func (r *resolver) usable(now time.Time) bool {
	return !r.aside || !now.Before(r.deadUntil)
}

// answeringLocked takes the resolver to be answering: no failures in a
// row, not set aside; r.mu is held.
func (r *resolver) answeringLocked() {
	r.failures, r.silentFrom, r.aside = 0, time.Time{}, false
	r.backoff, r.deadUntil = 0, time.Time{}
}

// success records an answer, after rtt (0: an answer whose time says
// nothing of the resolver). It returns true if the resolver was dead.
func (r *resolver) success(rtt time.Duration) (revived bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	revived = r.aside
	switch {
	case rtt <= 0:
	case r.srtt == 0:
		r.srtt = rtt
	default:
		r.srtt += (rtt - r.srtt) / 8
	}
	r.loss *= 0.9
	r.answeringLocked()
	r.answered++
	return revived
}

// failure records a query sent at sent that came to nothing. It returns
// true when the resolver has just been set aside. Queries sent before it
// was set aside that come to nothing after do not lengthen its back-off:
// only a probe that fails does.
// silent is that the query went unanswered, not refused or answered by
// another: only then does it take asideAfter of them to set it aside.
func (r *resolver) failure(sent, now time.Time, silent bool, asideAfter, minBackoff, maxBackoff time.Duration) (died bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loss = r.loss*0.9 + 0.1
	r.failures++
	if r.silentFrom.IsZero() || sent.Before(r.silentFrom) {
		r.silentFrom = sent
	}
	if !r.aside {
		if r.failures < deadAfter || silent && sent.Sub(r.silentFrom) < max(asideAfter, 2*r.srtt) {
			return false
		}
		r.aside = true
	} else if sent.Before(r.asideAt) {
		// Sent before it was set aside: it says no more.
		return false
	}
	died = r.backoff == 0
	if r.backoff == 0 {
		r.backoff = minBackoff
	} else {
		r.backoff = min(r.backoff*2, maxBackoff)
	}
	r.deadUntil, r.asideAt = now.Add(r.backoff), now
	return died
}

// ResolverStats is a snapshot of one resolver's health.
type ResolverStats struct {
	Endpoint Endpoint
	RTT      time.Duration
	Loss     float64
	Alive    bool
	Sent     uint64
	Answered uint64
	// Cover counts the cover lookups sent to the resolver; they are not
	// part of Sent.
	Cover uint64
	// Record is the record type it is asked in, where the pool chooses
	// ("txt", "aaaa", "a"), and Rate the queries a second its service is
	// let take now.
	Record string
	Rate   float64
	// Service is the service it belongs to (ServiceOf); Banned that the
	// service is left alone now, until BannedUntil.
	Service     string
	Banned      bool
	BannedUntil time.Time
	// Off is that it is left out.
	Off bool
}

// BanNote is what is remembered of a service's ban on a network: the
// rate it was banned at, in queries a second, and when.
type BanNote struct {
	Rate float64
	At   time.Time
}

// poolConfig is what a pool needs besides its resolvers.
type poolConfig struct {
	// fanout sends every query to this many resolvers at once.
	fanout int
	// timeout is how long a query waits for its answer.
	timeout time.Duration
	// rate, if set, is the queries a second each service is let take,
	// in place of the budget found for it.
	rate int
	// cover, if set, adds cover traffic.
	cover   *coverConfig
	options Options
	log     *slog.Logger
	// records are the record types resolvers start in, by resolver, as
	// remembered from before ("txt", "aaaa", "a").
	records map[string]string
	// system says whether an address is one of the resolvers of the
	// network the device is on (ServiceOf).
	system func(netip.Addr) bool
	// bans are what is remembered of the services' bans on this
	// network, by service; services, if set, the services the pool
	// shares with the carrier's other links, which then hold them.
	bans     map[string]BanNote
	services *serviceSet
	// twins is when queries go twice (twins.go).
	twins TwinsMode
	// itself, if its address is set, is the tunnel's server, asked itself beside the
	// resolvers (itself.go); itsChanged is told of what comes of it.
	itself     ItselfConfig
	itsChanged func(ItselfStats)
}

// pool is the link returned by DNS.OpenLink: every written message is a
// query sent to the best resolvers, each over its own transport; matching
// answers are returned by ReadFrom in arrival order.
type pool struct {
	// heard is who answered so far, a resolver, whatever it said, or the tunnel's server
	// itself, and when somebody last did.
	heard struct {
		sync.Mutex
		who phase.Whom
		at  time.Time
	}
	rmu       sync.Mutex
	resolvers []*resolver
	services  *serviceSet
	hints     map[string]string
	types     []dnsmessage.Type // nil: as the wire asks
	valid     func([]byte) bool
	// carried, if set, tells an answer that carried packets: only those
	// give a resolver's round trip.
	carried func([]byte) bool
	// prober, if set, makes a query of no session in a record type
	// (transport.Prober).
	prober func(rec uint16) ([]byte, error)
	// fellAt is, by record type, when a resolver was last found not to
	// carry it any more.
	fellAt     map[int]time.Time
	fanout     int
	timeout    time.Duration
	rate       int
	cover      *coverConfig
	asideAfter time.Duration
	minBackoff time.Duration
	maxBackoff time.Duration
	explore    int // one query in this many explores
	log        *slog.Logger
	options    Options
	system     func(netip.Addr) bool
	// banSilence, leaves and growEvery are those of the same names, but
	// in tests.
	banSilence time.Duration
	leaves     []time.Duration
	growEvery  time.Duration

	// Twin queries (twins.go): when, whether now, the queries whose fate
	// is known, and how many queries wait for budget, which twins leave
	// what is left over to.
	twinsMode TwinsMode
	twinsOn   atomic.Bool
	loss      lossTally
	waiting   atomic.Int32

	// setAside are the resolvers set aside lately, for forgive;
	// stalledAt is the last time the line was seen stalled, and stallOn
	// that it is taken to be, until a service answers.
	pmu       sync.Mutex
	setAside  []aside
	stalledAt time.Time
	stallOn   bool

	// its is the tunnel's server asked itself; nil where it is not.
	its *itself

	// said is what the pool says of itself in the log once a while.
	said poolSaid

	responses chan []byte
	slots     chan struct{}

	ctx    context.Context // done when the pool is closed
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool

	closeOnce    sync.Once
	wg           sync.WaitGroup
	readDeadline *deadline.Deadline
	onClose      func()
}

// aside is a resolver set aside at a time.
type aside struct {
	at time.Time
	r  *resolver
}

func newPool(endpoints []Endpoint, cfg poolConfig) *pool {
	p := &pool{
		fanout:       min(max(cfg.fanout, 1), len(endpoints)),
		timeout:      cfg.timeout,
		rate:         cfg.rate,
		cover:        cfg.cover,
		asideAfter:   asideAfter,
		minBackoff:   minBackoff,
		maxBackoff:   maxBackoff,
		explore:      exploreOneIn,
		log:          cfg.log,
		system:       cfg.system,
		services:     cfg.services,
		banSilence:   banSilence,
		leaves:       leaves,
		growEvery:    growEvery,
		twinsMode:    cfg.twins,
		responses:    make(chan []byte, responseQueue),
		slots:        make(chan struct{}, maxInFlight),
		readDeadline: deadline.New(),
	}
	if p.services == nil {
		p.services = newServiceSet(cfg.bans)
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.options = cfg.options
	p.add(endpoints, cfg.records)
	if p.cover != nil {
		p.spawn(p.coverLoop)
	}
	p.twinsOn.Store(p.twinsMode != TwinsOff)
	if cfg.itself.Addr.IsValid() && len(cfg.itself.Names) > 0 {
		p.its = newItself(p, cfg.itself, p.log)
		p.its.changed = cfg.itsChanged
		p.spawn(p.its.loop)
	}
	p.spawn(p.serviceLoop)
	return p
}

// add takes resolvers into the pool, those it does not have already, each
// to start in the record type hints name for it, if any.
func (p *pool) add(endpoints []Endpoint, hints map[string]string) []Endpoint {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	if len(hints) > 0 {
		merged := maps.Clone(p.hints)
		if merged == nil {
			merged = map[string]string{}
		}
		maps.Copy(merged, hints)
		p.hints = merged
	}
	have := make(map[Endpoint]bool, len(p.resolvers))
	for _, r := range p.resolvers {
		have[r.endpoint] = true
	}
	var added []Endpoint
	now := time.Now()
	for _, e := range endpoints {
		if have[e] {
			continue
		}
		have[e] = true
		name := ServiceOf(e, p.system)
		svc := p.services.get(name, now)
		if domesticOf(e, p.system) {
			svc.setDomestic()
		}
		if isModem(e, p.system) {
			svc.setModem()
		}
		r := &resolver{endpoint: e, client: NewClient(e, p.options), svc: svc}
		r.rec = p.hintFor(e)
		p.resolvers = append(p.resolvers, r)
		added = append(added, e)
	}
	return added
}

// hintFor is the index of the record type a resolver starts in: the one
// remembered for it, among the pool's types, else the roomiest.
func (p *pool) hintFor(e Endpoint) int {
	name, ok := p.hints[e.String()]
	if !ok {
		return 0
	}
	for i, t := range p.types {
		if typeName(t) == name {
			return i
		}
	}
	return 0
}

// list is the pool's resolvers as they are now.
func (p *pool) list() []*resolver {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	return p.resolvers
}

// serviceList is the services of the pool's resolvers.
func (p *pool) serviceList() []*service {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	var out []*service
	for _, r := range p.resolvers {
		if !slices.Contains(out, r.svc) {
			out = append(out, r.svc)
		}
	}
	return out
}

// inUse returns the resolvers not left out.
func (p *pool) inUse() []*resolver {
	all := p.list()
	out := make([]*resolver, 0, len(all))
	for _, r := range all {
		r.mu.Lock()
		off := r.off
		r.mu.Unlock()
		if !off {
			out = append(out, r)
		}
	}
	return out
}

// setOff leaves out the resolvers in off, and no others.
func (p *pool) setOff(off map[Endpoint]bool) {
	for _, r := range p.list() {
		r.mu.Lock()
		r.off = off[r.endpoint]
		r.mu.Unlock()
	}
}

// ChooseRecords lets the pool choose, for each resolver, the record type a
// query asks for: the wire asks in types[0], and each resolver is asked in
// the roomiest of types it carries; valid tells an answer that carries the
// tunnel from one that does not (a censor's). With one type, queries go as
// the wire asks, and only valid answers are passed on.
func (p *pool) ChooseRecords(types []uint16, valid func([]byte) bool) {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	p.valid = valid
	p.types = nil
	for _, t := range types {
		p.types = append(p.types, dnsmessage.Type(t))
	}
	for _, r := range p.resolvers {
		r.mu.Lock()
		r.rec = min(p.hintFor(r.endpoint), max(len(p.types)-1, 0))
		r.mu.Unlock()
	}
}

// TellCarried takes how to tell an answer that carried the tunnel's
// packets from one that came back with nothing in it: only the first give
// a resolver's round trip.
func (p *pool) TellCarried(carried func([]byte) bool) {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	p.carried = carried
}

// SetProber takes how to make a query of no session in a record type: one
// that tells, of a resolver, whether it carries the type, and touches no
// session.
func (p *pool) SetProber(probe func(rec uint16) ([]byte, error)) {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	p.prober = probe
}

// SmallestRecord is the least roomy record type a usable resolver is asked
// in now: what fits every answer. 0 where the pool does not choose.
func (p *pool) SmallestRecord() uint16 {
	p.rmu.Lock()
	types := p.types
	p.rmu.Unlock()
	if len(types) < 2 {
		return 0
	}
	now := time.Now()
	worst, any := 0, false
	all := p.inUse()
	for _, r := range all {
		r.mu.Lock()
		if r.usable(now) {
			worst, any = max(worst, r.rec), true
		}
		r.mu.Unlock()
	}
	if !any {
		for _, r := range all {
			r.mu.Lock()
			worst = max(worst, r.rec)
			r.mu.Unlock()
		}
	}
	return uint16(types[worst])
}

// RoomiestRecord is the roomiest record type a resolver in use has carried
// and is asked in now; 0 where the pool does not choose, or while no
// resolver answers. In use is one a query may go to: not left out nor set
// aside, not of a service on its leave or silent for longer than
// banSilence, nor inside the country where those outside answer.
func (p *pool) RoomiestRecord() uint16 {
	p.rmu.Lock()
	types := p.types
	p.rmu.Unlock()
	if len(types) < 2 {
		return 0
	}
	if p.its != nil && p.its.open() {
		return uint16(types[0]) // the server itself answers in any
	}
	now := time.Now()
	domestic := p.needDomestic(now)
	best := -1
	for _, r := range p.inUse() {
		if !domestic && r.svc.isDomestic() {
			continue
		}
		r.svc.mu.Lock()
		ok := !r.svc.bannedLocked(now) && r.svc.silentForLocked(now) <= p.banSilence
		r.svc.mu.Unlock()
		r.mu.Lock()
		if ok && !r.aside && r.carried&(1<<r.rec) != 0 && (best < 0 || r.rec < best) {
			best = r.rec
		}
		r.mu.Unlock()
	}
	if best < 0 {
		return 0
	}
	return uint16(types[best])
}

// lookIntoTypes looks into the record type of the resolvers that went
// silent in theirs (resolver.silentIn).
func (p *pool) lookIntoTypes(now time.Time) {
	p.rmu.Lock()
	types := p.types
	p.rmu.Unlock()
	if len(types) < 2 {
		return
	}
	all := p.list()
	silent := make([]bool, len(types))
	for _, r := range all {
		if r.silentIn(types, now) {
			r.mu.Lock()
			silent[r.rec] = true
			r.mu.Unlock()
			p.probe(r, types)
		}
	}
	for rec, is := range silent {
		var fell time.Time
		left := typeWith
		if !is {
			p.rmu.Lock()
			fell = p.fellAt[rec]
			p.rmu.Unlock()
			if left = 1; fell.IsZero() || now.Sub(fell) > typeFellFor {
				continue
			}
		}
		for _, r := range all {
			if left > 0 && r.unheardIn(rec, fell, types, now) {
				left--
				p.probe(r, types)
			}
		}
	}
}

// serviceLoop looks at the line every half second, and grows the
// services' budgets, where no rate is set.
func (p *pool) serviceLoop() {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case now := <-t.C:
			p.stalledSince(now, now)
			p.lookIntoTypes(now)
			p.twinsDecide(now)
			p.say(now)
			if p.rate > 0 {
				continue
			}
			if why, was, is := p.services.total.tick(now, p.stalled(now), p.srtt(now)); why != "" {
				p.log.Info("DNS budget of all services together", "why", why, "from", math.Round(was), "to", math.Round(is))
			}
			all := p.serviceList()
			banned := false
			for _, s := range all {
				s.mu.Lock()
				banned = banned || s.bannedLocked(now)
				s.mu.Unlock()
			}
			for _, s := range all {
				s.grow(now, banned, p.growEvery)
			}
		}
	}
}

// total is the budget of all the pool's services together, or nil when
// each service is asked at a fixed rate.
func (p *pool) total() *total {
	if p.rate > 0 {
		return nil
	}
	return p.services.total
}

// srtt is the longest round trip of the services that answered within
// liveFor.
func (p *pool) srtt(now time.Time) time.Duration {
	var most time.Duration
	for _, s := range p.serviceList() {
		s.mu.Lock()
		if !s.lastAnswer.IsZero() && now.Sub(s.lastAnswer) <= liveFor {
			most = max(most, s.srtt)
		}
		s.mu.Unlock()
	}
	return most
}

// stalled reports whether the line, not a service, is what went silent:
// of the services that answered within liveFor, were asked within
// banSilence and are not on a leave, at least two, and more than half,
// have been asked without answering for stallAfter, or three of their
// round trips. One that has not answered for long says nothing of the
// line.
func (p *pool) stalled(now time.Time) bool {
	live, silent := 0, 0
	for _, s := range p.serviceList() {
		s.mu.Lock()
		if !s.lastAnswer.IsZero() && now.Sub(s.lastAnswer) <= liveFor && now.Sub(s.lastSent) <= p.banSilence && !s.bannedLocked(now) {
			live++
			if s.silentForLocked(now) >= max(stallAfter, 3*s.srtt) {
				silent++
			}
		}
		s.mu.Unlock()
	}
	return silent >= 2 && 2*silent > live
}

// stalledSince reports whether the line was seen stalled at any time from
// sent to now: a query sent then that came to nothing says nothing of the
// resolver it went to. Once seen stalled, the line is taken to be until
// any service answers again, however long that is.
func (p *pool) stalledSince(sent, now time.Time) bool {
	stalled := p.stalled(now)
	p.pmu.Lock()
	defer p.pmu.Unlock()
	if stalled {
		p.stallOn = true
	}
	if p.stallOn {
		p.stalledAt = now
	}
	return !p.stalledAt.IsZero() && !p.stalledAt.Before(sent)
}

// othersAnswering counts the services other than svc, not on a leave,
// that answered after since, and are answering now: answered within
// stallAfter, or one of their round trips. On a line that went silent
// none is, however lately it answered before the silence: a service whose
// silence began a little before the line's is not taken to have banned
// the device while the line has not yet been seen to stall (three round
// trips; with round trips of 3 s, 9 s, and a ban takes 10).
func (p *pool) othersAnswering(svc *service, since, now time.Time) int {
	n := 0
	for _, s := range p.serviceList() {
		if s == svc {
			continue
		}
		s.mu.Lock()
		if s.lastAnswer.After(since) && now.Sub(s.lastAnswer) <= max(stallAfter, s.srtt) && !s.bannedLocked(now) {
			n++
		}
		s.mu.Unlock()
	}
	return n
}

// pick chooses up to n resolvers, of as many services; fewer, or none,
// when the services' budgets leave no more. Among usable ones it
// repeatedly takes the better of two at random ("power of two choices"),
// which favours good resolvers without sending everything to one; now and
// then the first is taken at random instead, to explore. When none is
// usable, the one whose back-off ends first is probed. A service on its
// leave is asked nothing, but its one query when the leave is over.
func (p *pool) pick(n int, now time.Time) []*resolver {
	return p.pickBut(n, now, nil)
}

// domesticOf reports whether a resolver is inside the country: one the
// system gives for the network the device is on (system), or one of the
// list of those inside Iran. A resolver at a private address that the
// system does not give (a server on the same network, as a test has) is
// not.
var domesticOf = func(e Endpoint, system func(netip.Addr) bool) bool {
	a := e.Addr.Addr().Unmap()
	return system != nil && system(a) || resolverlists.InIran(a)
}

// WhoIs is who answered where a resolver, e, did with something of its own, and not with what
// the tunnel's server says: system are the system's own.
func WhoIs(e Endpoint, system func(netip.Addr) bool) phase.Whom {
	if domesticOf(e, system) {
		return phase.Inside
	}
	return phase.Outside
}

// hears notes that who answered now.
func (p *pool) hears(who phase.Whom) {
	p.heard.Lock()
	defer p.heard.Unlock()
	p.heard.who, p.heard.at = max(p.heard.who, who), time.Now()
}

// whoAnswered is who did so far, and when somebody last did.
func (p *pool) whoAnswered() (phase.Whom, time.Time) {
	p.heard.Lock()
	defer p.heard.Unlock()
	return p.heard.who, p.heard.at
}

// isModem reports whether a resolver is one the system gives at a private
// or link-local address: the home's modem, which the DNS of every device
// in the home goes through.
func isModem(e Endpoint, system func(netip.Addr) bool) bool {
	a := e.Addr.Addr().Unmap()
	return system != nil && system(a) && (a.IsPrivate() || a.IsLinkLocalUnicast())
}

// needDomestic reports whether the services inside the country are to be
// asked: fewer than foreignEnough of those outside answer, not on a leave,
// with a resolver that is not set aside, and silent no longer than
// banSilence.
func (p *pool) needDomestic(now time.Time) bool {
	answering := map[*service]bool{}
	for _, r := range p.inUse() {
		if answering[r.svc] {
			continue
		}
		r.mu.Lock()
		ok := r.usable(now)
		r.mu.Unlock()
		r.svc.mu.Lock()
		ok = ok && !r.svc.domestic && !r.svc.bannedLocked(now) && r.svc.silentForLocked(now) <= p.banSilence
		r.svc.mu.Unlock()
		if ok {
			answering[r.svc] = true
			if len(answering) >= foreignEnough {
				return false
			}
		}
	}
	return true
}

// pickBut is pick, among the resolvers of services other than but.
func (p *pool) pickBut(n int, now time.Time, but *service) []*resolver {
	all := p.inUse()
	if len(all) == 0 {
		return nil
	}
	domestic := p.needDomestic(now)
	exploring := rand.IntN(p.explore) == 0
	var cands, quiet, waiting []*resolver
	for _, r := range all {
		if r.svc == but || !domestic && r.svc.isDomestic() {
			continue
		}
		r.svc.mu.Lock()
		banned := !r.svc.bannedUntil.IsZero() && (now.Before(r.svc.bannedUntil) || r.svc.testing)
		silent := r.svc.silentForLocked(now) > p.banSilence
		r.svc.mu.Unlock()
		if banned {
			continue
		}
		r.mu.Lock()
		ok := r.usable(now)
		r.mu.Unlock()
		switch {
		case !ok:
			waiting = append(waiting, r)
		case silent:
			quiet = append(quiet, r)
		default:
			cands = append(cands, r)
		}
	}
	// A resolver of a service silent for longer than banSilence is asked
	// only when none other can be, or to explore: its round trip, from
	// before it fell silent, would otherwise have it chosen over one not
	// yet asked, such as one inside the country when those outside are
	// cut.
	if len(cands) == 0 || exploring {
		cands = append(cands, quiet...)
	}
	if len(cands) == 0 {
		var soonest *resolver
		var at time.Time
		for _, r := range waiting {
			r.mu.Lock()
			until := r.deadUntil
			r.mu.Unlock()
			if soonest == nil || until.Before(at) {
				soonest, at = r, until
			}
		}
		if soonest == nil || !soonest.svc.allow(now, p.rate) {
			return nil
		}
		return []*resolver{soonest}
	}

	picked := make([]*resolver, 0, n)
	for len(picked) < n && len(cands) > 0 {
		i := rand.IntN(len(cands))
		if len(cands) > 1 && !(exploring && len(picked) == 0) {
			j := rand.IntN(len(cands) - 1)
			if j >= i {
				j++
			}
			if cands[j].scoreNow(now) < cands[i].scoreNow(now) {
				i = j
			}
		}
		chosen := cands[i]
		if chosen.svc.allow(now, p.rate) {
			picked = append(picked, chosen)
			// One query goes to a service once.
			cands = slices.DeleteFunc(cands, func(r *resolver) bool { return r.svc == chosen.svc })
		} else {
			// The service's budget is spent: its other resolvers take
			// it too.
			cands = slices.DeleteFunc(cands, func(r *resolver) bool { return r.svc == chosen.svc })
		}
	}
	return picked
}

// WriteTo sends msg as a query to the chosen resolvers. When the services'
// budgets allow none now, it waits for one, up to paceAtMost, and then
// drops it.
//
// Where the tunnel's server itself answers, it goes there instead, once there is room for it
// (itself.go); and to both while that is not known.
func (p *pool) WriteTo(msg []byte, _ net.Addr) (int, error) {
	if p.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if _, err := parseQuestion(msg); err != nil {
		return 0, err
	}
	_, err := p.WriteLate(func() ([]byte, error) { return msg, nil })
	return len(msg), err
}

// WriteLate implements transport.LateWriter: as WriteTo, of a query that is made once the
// budgets allow it. What goes in one is then what is wanted most at that moment, and not what
// was when it began to wait; and nothing is lost with one that waited in vain.
func (p *pool) WriteLate(make func() ([]byte, error)) (went bool, err error) {
	if p.ctx.Err() != nil {
		return false, net.ErrClosed
	}
	var msg []byte
	made := func() bool {
		if msg == nil {
			if msg, err = make(); err == nil && msg != nil {
				_, err = parseQuestion(msg)
			}
		}
		return err == nil && msg != nil
	}
	deadline := time.Now().Add(paceAtMost)
	waiting, held := false, false
	defer func() {
		if waiting {
			p.waiting.Add(-1)
		}
	}()
	tot := p.total()
	itself := false // it went to the server itself
	var itsFree chan struct{}
	if p.its != nil {
		itsFree = p.its.free
	}
	for {
		now := time.Now()
		if p.its != nil {
			asks, enough, full := p.its.may(now, itself)
			if asks {
				if !made() {
					return false, err
				}
				p.its.ask(msg, now)
				itself = true
			}
			if enough {
				if p.its.resolversDue(now) {
					p.copy(msg, now)
				}
				return true, nil
			}
			if full {
				if !now.Before(deadline) {
					return false, nil // as on a full link
				}
				select {
				case <-itsFree:
				case <-time.After(deadline.Sub(now)):
				case <-p.ctx.Done():
					return false, net.ErrClosed
				}
				continue
			}
		}
		var wait time.Duration
		ok := true
		if tot != nil {
			wait = tot.wait(now, p.fanout, !held)
			held = held || wait > 0
		}
		if wait == 0 {
			picked := p.pick(p.fanout, now)
			if len(picked) > 0 {
				if !made() {
					for _, r := range picked {
						r.svc.unspent()
					}
					return false, err
				}
				if tot != nil {
					tot.take(now, len(picked))
				}
				for _, r := range picked {
					if err := p.send(r, msg, false); err != nil {
						return false, err
					}
				}
				if p.fanout == 1 && p.twinsOn.Load() {
					p.sendTwin(picked[0], msg, now)
				}
				return true, nil
			}
			wait, ok = p.untilBudget(now)
		}
		if !ok || now.Add(wait).After(deadline) {
			return itself, nil // as on a full link
		}
		if !waiting {
			waiting = true
			p.waiting.Add(1)
		}
		select {
		case <-time.After(max(wait, time.Millisecond)):
		case <-itsFree: // it may have begun to answer
		case <-p.ctx.Done():
			return false, net.ErrClosed
		}
	}
}

// copy sends msg to a resolver, if their budgets allow it now.
func (p *pool) copy(msg []byte, now time.Time) bool {
	tot := p.total()
	if tot != nil && tot.wait(now, 1, false) > 0 {
		return false
	}
	picked := p.pick(1, now)
	if len(picked) == 0 {
		return false
	}
	if tot != nil {
		tot.take(now, 1)
	}
	return p.send(picked[0], msg, false) == nil
}

// noneAnswers reports whether no service answered within the last of time before now.
func (p *pool) noneAnswers(now time.Time, last time.Duration) bool {
	for _, s := range p.serviceList() {
		s.mu.Lock()
		at := s.lastAnswer
		s.mu.Unlock()
		if !at.IsZero() && now.Sub(at) < last {
			return false
		}
	}
	return true
}

// OtherNames are the names the tunnel's server is asked itself under, where it is
// (transport.Renamer).
func (p *pool) OtherNames() []string {
	if p.its == nil {
		return nil
	}
	return slices.Clone(p.its.names)
}

// RenameWith takes how a query is written under one of them.
func (p *pool) RenameWith(rename func(query []byte, name string) ([]byte, error)) {
	if p.its != nil {
		p.its.mu.Lock()
		p.its.rename = rename
		p.its.mu.Unlock()
	}
}

// sendTwin sends msg, just sent to first, to a resolver of another service
// too, if there is one with budget left over for it (pickTwin).
func (p *pool) sendTwin(first *resolver, msg []byte, now time.Time) {
	q, err := parseQuestion(msg)
	if err != nil {
		return
	}
	p.rmu.Lock()
	types := p.types
	p.rmu.Unlock()
	t := q.typ
	if len(types) > 1 {
		t = first.typeFor(types, q.typ)
	}
	tot := p.total()
	if tot != nil && !tot.spare(now) {
		return
	}
	if twin := p.pickTwin(first, t, q.typ, types, now); twin != nil {
		p.send(twin, msg, false)
	} else if tot != nil {
		tot.take(now, -1)
	}
}

// untilBudget is how long until a service of a resolver that may be asked
// allows a query; ok is false when there is none to wait for.
func (p *pool) untilBudget(now time.Time) (wait time.Duration, ok bool) {
	domestic := p.needDomestic(now)
	for _, r := range p.inUse() {
		if !domestic && r.svc.isDomestic() {
			continue
		}
		r.mu.Lock()
		usable := r.usable(now)
		r.mu.Unlock()
		if !usable {
			continue
		}
		if w, can := r.svc.untilToken(now, p.rate); can && (!ok || w < wait) {
			wait, ok = w, true
		}
	}
	return wait, ok
}

// send sends msg to r, in the record type for r, unless too many queries
// are under way. resent is that it was sent before, to a resolver whose
// connection was lost with it.
func (p *pool) send(r *resolver, msg []byte, resent bool) error {
	q, err := parseQuestion(msg)
	if err != nil {
		return err
	}
	p.rmu.Lock()
	types := p.types
	p.rmu.Unlock()
	t := q.typ
	query := append([]byte(nil), msg...)
	if len(types) > 1 {
		if t = r.typeFor(types, q.typ); t != q.typ {
			query = withType(query, t)
		}
	}
	select {
	case p.slots <- struct{}{}:
	default:
		return nil // too many queries in flight: drop
	}
	started := p.spawn(func() {
		defer func() { <-p.slots }()
		p.query(r, msg, query, t, types, resent)
	})
	if !started {
		<-p.slots
		return net.ErrClosed
	}
	return nil
}

// spawn runs f in a goroutine unless the pool is closed. Registering under
// the lock orders every wg.Add before the wg.Wait in Close.
func (p *pool) spawn(f func()) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		f()
	}()
	return true
}

// query asks r query, msg as the wire wrote it in type t, and passes on
// the answer.
func (p *pool) query(r *resolver, msg, query []byte, t dnsmessage.Type, types []dnsmessage.Type, resent bool) {
	ctx, cancel := context.WithTimeout(p.ctx, p.timeout)
	defer cancel()

	sent := time.Now()
	r.mu.Lock()
	r.sent++
	r.mu.Unlock()
	r.sentIn(t, types, sent)
	r.svc.sent(sent)
	p.said.sent.Add(1)
	tot := p.total()
	if tot != nil {
		tot.sentAt(sent)
	}

	resp, rtt, err := r.client.Exchange(ctx, query)
	now := time.Now()
	if err != nil {
		if p.ctx.Err() != nil {
			return // closed under us; not the resolver's fault
		}
		if errors.Is(err, ErrConnLost) && !resent {
			p.resend(r, msg, now)
		}
		p.missed(r, t, types, sent, now, false, err)
		return
	}
	p.rmu.Lock()
	valid := p.valid
	p.rmu.Unlock()
	if valid != nil && !valid(resp) {
		// It answered, but not with the tunnel: a censor's answer, or
		// the type is not let through.
		p.hears(WhoIs(r.endpoint, p.system))
		r.svc.answered(now, rtt)
		p.missed(r, t, types, sent, now, true, nil)
		return
	}
	if len(types) > 1 && r.held(t, types) {
		p.try(r, types)
	}
	// An answer that came back with nothing in it says how long the
	// server held it, or that the resolver's type is too small for what
	// the server sends: not how fast the resolver is.
	p.rmu.Lock()
	carried := p.carried
	p.rmu.Unlock()
	brought := carried == nil || carried(resp)
	if !brought {
		rtt = 0
	}
	p.hears(phase.Outside)
	p.loss.add(now, false)
	if p.said.answered.Add(1); !brought {
		p.said.empty.Add(1)
	}
	if tot != nil {
		tot.answeredAt(sent, now, brought)
	}
	if r.success(rtt) {
		p.said.back(r.endpoint.String())
	}
	if r.svc.answered(now, rtt) {
		p.log.Info("service answers again after its leave", "service", r.svc.name)
	}
	p.forgive(now)
	select {
	case p.responses <- resp:
	default:
	}
}

// lookQueries is in how many queries a resolver is asked in its own type
// where it is looked into: as many as leave one chance in a hundred that
// the line loses them all, by what it lost of the last queries, between
// trialQueries and lookMost. A line that loses every other query would
// otherwise move one resolver in eight looks down for nothing.
func (p *pool) lookQueries(now time.Time) int {
	known, lost := p.loss.over(now, twinsOffWindow)
	if known < twinsSample || lost == 0 {
		return trialQueries
	}
	if lost >= known {
		return lookMost
	}
	n := math.Ceil(math.Log(0.01) / math.Log(float64(lost)/float64(known)))
	return min(max(int(n), trialQueries), lookMost)
}

// probe asks r queries of no session at once: two in the least roomy type,
// lookQueries in its own; what comes of them tells whether its type is
// what is not let through (resolver.probed). When it cannot be asked now,
// it is when the next query in its type comes to nothing.
func (p *pool) probe(r *resolver, types []dnsmessage.Type) {
	r.mu.Lock()
	rec := r.rec
	r.mu.Unlock()
	asked := time.Now()
	const leasts = 2
	answers, ok := p.ask(r, &r.lookedAt, append(slices.Repeat([]dnsmessage.Type{types[len(types)-1]}, leasts), slices.Repeat([]dnsmessage.Type{types[rec]}, p.lookQueries(asked))...))
	if !ok {
		r.probed(-1, asked, false, false, types, p.log)
		return
	}
	p.spawn(func() {
		least, own := false, false
		wait := time.NewTimer(p.timeout + typeWait)
		defer wait.Stop()
		for going := true; going && !own; {
			select {
			case a, more := <-answers:
				switch {
				case !more:
					going = false
				case !a.ok:
				case a.at >= leasts:
					own = true
				case !least:
					least = true
					wait.Reset(max(typeWait, time.Since(asked)))
				}
			case <-wait.C:
				going = false
			}
		}
		if r.probed(rec, asked, least, own, types, p.log) {
			p.rmu.Lock()
			if p.fellAt == nil {
				p.fellAt = map[int]time.Time{}
			}
			p.fellAt[rec] = asked
			p.rmu.Unlock()
		}
	})
}

// try asks r trialQueries queries of no session at once, in the type
// roomier than its own; one answered is enough to go back to it
// (resolver.tried).
func (p *pool) try(r *resolver, types []dnsmessage.Type) {
	r.mu.Lock()
	rec := r.rec
	r.mu.Unlock()
	if rec == 0 {
		r.tried(rec, false, types, p.log)
		return
	}
	answers, ok := p.ask(r, &r.triedAt, slices.Repeat([]dnsmessage.Type{types[rec-1]}, trialQueries))
	if !ok {
		// Not now: when the next answer in its type comes.
		r.mu.Lock()
		r.trying = false
		r.good = max(r.need-1, 0)
		r.mu.Unlock()
		return
	}
	p.spawn(func() {
		any := false
		for a := range answers {
			any = any || a.ok
		}
		r.tried(rec, any, types, p.log)
	})
}

// looked is what came of one query of no session: the one at at of those
// asked, and whether it was answered with the tunnel's records.
type looked struct {
	at int
	ok bool
}

// ask sends r a query of no session in each of the types; what comes of
// each is told on answers as it comes, which is closed after the last. ok
// is false when it looked at r so (last, one of its times) less than
// lookEvery ago, or there is no wire to make them.
func (p *pool) ask(r *resolver, last *time.Time, asked []dnsmessage.Type) (answers <-chan looked, ok bool) {
	p.rmu.Lock()
	prober, valid := p.prober, p.valid
	p.rmu.Unlock()
	if prober == nil || p.ctx.Err() != nil {
		return nil, false
	}
	queries := make([][]byte, len(asked))
	for i, t := range asked {
		q, err := prober(uint16(t))
		if err != nil {
			return nil, false
		}
		queries[i] = q
	}
	// Out of the service's budget where it has room; a look goes anyway,
	// but one at most every lookEvery for a resolver: the queries that
	// carry the tunnel would otherwise always take the room first.
	now := time.Now()
	r.mu.Lock()
	if !last.IsZero() && now.Sub(*last) < lookEvery {
		r.mu.Unlock()
		return nil, false
	}
	*last = now
	r.mu.Unlock()
	for range queries {
		r.svc.allow(now, p.rate)
	}
	got := make(chan looked, len(asked))
	var wg sync.WaitGroup
	for i, q := range queries {
		wg.Add(1)
		started := p.spawn(func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(p.ctx, p.timeout)
			defer cancel()
			r.svc.sent(time.Now())
			resp, _, err := r.client.Exchange(ctx, q)
			if err != nil {
				return
			}
			// An answer, whatever it holds, is the service answering.
			r.svc.answered(time.Now(), 0)
			got <- looked{i, valid == nil || valid(resp)}
		})
		if !started {
			wg.Done()
		}
	}
	go func() { wg.Wait(); close(got) }()
	return got, true
}

// resend sends msg once more, at once, after the connection it went over
// to r was lost: to a resolver of another service if there is one to
// take it, else to r again, over a new connection.
func (p *pool) resend(r *resolver, msg []byte, now time.Time) {
	other := r
	if picked := p.pickBut(1, now, r.svc); len(picked) > 0 {
		other = picked[0]
	}
	p.send(other, msg, true)
}

// missed records a query to r, in type t, sent at sent, that came to
// nothing: unanswered (err), or answered without the tunnel (censored).
// While the line is stalled, an unanswered one counts against nothing.
func (p *pool) missed(r *resolver, t dnsmessage.Type, types []dnsmessage.Type, sent, now time.Time, censored bool, err error) {
	// Its type is looked into even while the line stalls: the queries
	// that do it tell a type every resolver drops from a line that
	// carries nothing.
	if len(types) > 1 {
		counts, probe := r.missed(t, types, censored, p.log)
		if probe {
			p.probe(r, types)
		}
		if !counts {
			return
		}
	}
	if !censored && p.stalledSince(sent, now) {
		return
	}
	if !censored {
		p.loss.add(now, true)
		p.said.lost.Add(1)
	}
	silent := !censored && (err == nil || errors.Is(err, ErrNoAnswer) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded))
	if r.failure(sent, now, silent, p.asideAfter, p.minBackoff, p.maxBackoff) {
		if censored {
			p.log.Info("resolver answers without the tunnel; setting it aside", "resolver", r.endpoint.String(), "type", typeName(t))
		} else {
			p.said.aside(r.endpoint.String())
		}
		p.pmu.Lock()
		p.setAside = append(p.setAside, aside{at: now, r: r})
		p.pmu.Unlock()
	}
	if censored {
		return
	}
	if r.svc.missed(sent, now, p.leaves) {
		r.svc.mu.Lock()
		until := r.svc.bannedUntil
		r.svc.mu.Unlock()
		p.log.Info("service still silent after its leave; leaving it alone longer", "service", r.svc.name, "until", until.Format(time.TimeOnly))
		return
	}
	if from, ok := r.svc.mayBan(now, p.banSilence); ok && !p.stalledSince(now, now) {
		if others := p.othersAnswering(r.svc, from, now); others > 0 {
			// The rate is remembered for the network only where it says
			// something of the service: not one the line was seen to
			// stall within, nor one too low to be a service's limit.
			b := r.svc.ban(now, p.leaves, !p.stalledSince(from, now))
			// One line with what a ban was seen at, for the numbers of
			// real networks: the rate the service was asked at, its
			// budget then, and how many others answered meanwhile.
			p.log.Warn("DNS service went silent while others answer: banned, as it looks; leaving it alone", "service", r.svc.name,
				"rate", math.Round(b.asked*10)/10, "budget", math.Round(b.budget*10)/10, "others_answering", others,
				"for", b.leave)
		}
	}
}

// forgive takes back the resolvers set aside within forgiveWindow, once
// one answers, if they were of most of the services, at least two: the
// line was down, not they. An answer also ends a stall.
func (p *pool) forgive(now time.Time) {
	p.pmu.Lock()
	defer p.pmu.Unlock()
	p.stallOn = false
	if len(p.setAside) == 0 {
		return
	}
	p.setAside = slices.DeleteFunc(p.setAside, func(a aside) bool { return now.Sub(a.at) > forgiveWindow })
	hit := map[*service]bool{}
	for _, a := range p.setAside {
		hit[a.r.svc] = true
	}
	inUse := map[*service]bool{}
	for _, r := range p.inUse() {
		inUse[r.svc] = true
	}
	if len(hit) < 2 || 2*len(hit) < len(inUse) {
		return
	}
	for _, a := range p.setAside {
		a.r.mu.Lock()
		a.r.answeringLocked()
		a.r.mu.Unlock()
	}
	p.log.Info("resolvers of most services were set aside at once: the line, not they; taking them back", "resolvers", len(p.setAside))
	p.setAside = nil
}

// ReadFrom returns the next answer.
func (p *pool) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case resp := <-p.responses:
		return copy(b, resp), transport.PeerAddr{}, nil
	case <-p.ctx.Done():
		return 0, nil, net.ErrClosed
	case <-p.readDeadline.Done():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

// Close stops all queries in flight and drops the connections to the
// resolvers.
func (p *pool) Close() error {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		p.cancel()
		p.wg.Wait()
		for _, r := range p.list() {
			r.client.Close()
		}
		if p.onClose != nil {
			p.onClose()
		}
	})
	return nil
}

// Stats reports the health of every resolver.
func (p *pool) Stats() []ResolverStats {
	now := time.Now()
	p.rmu.Lock()
	types := p.types
	p.rmu.Unlock()
	all := p.list()
	out := make([]ResolverStats, 0, len(all))
	for _, r := range all {
		sv := r.svc.stats(now)
		r.mu.Lock()
		st := ResolverStats{
			Endpoint: r.endpoint, RTT: r.srtt, Loss: r.loss, Alive: r.usable(now) && !sv.Banned,
			Sent: r.sent, Answered: r.answered, Cover: r.cover, Rate: sv.Rate, Off: r.off,
			Service: sv.Name, Banned: sv.Banned, BannedUntil: sv.Until,
		}
		if p.rate > 0 {
			st.Rate = 0
		}
		if len(types) > 0 {
			st.Record = typeName(types[r.rec])
		}
		r.mu.Unlock()
		out = append(out, st)
	}
	return out
}

// Services reports the pool's services.
func (p *pool) Services() []ServiceStats {
	now := time.Now()
	var out []ServiceStats
	for _, s := range p.serviceList() {
		out = append(out, s.stats(now))
	}
	slices.SortFunc(out, func(a, b ServiceStats) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (p *pool) LocalAddr() net.Addr { return transport.PeerAddr{} }

func (p *pool) SetDeadline(t time.Time) error {
	p.readDeadline.Set(t)
	return nil
}

func (p *pool) SetReadDeadline(t time.Time) error {
	p.readDeadline.Set(t)
	return nil
}

func (p *pool) SetWriteDeadline(time.Time) error { return nil }
