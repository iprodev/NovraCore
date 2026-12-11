// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/deadline"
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

	// A resolver is set aside after deadAfter failures in a row, for
	// minBackoff at first and up to maxBackoff, doubling each time it
	// fails a probe. When the time is up it gets one probe query.
	deadAfter  = 4
	minBackoff = 10 * time.Second
	maxBackoff = 2 * time.Minute

	// priorRTT stands in for a resolver that has not answered yet.
	priorRTT = 500 * time.Millisecond

	// One query in exploreOneIn goes to a resolver chosen without regard
	// to its score. That is how a resolver nothing is known about yet, or
	// one that looked bad a while ago, gets the chance to prove better
	// than the ones in use.
	exploreOneIn = 32

	// Record types, where the wire lets the pool choose them: a resolver
	// is asked in the next less roomy type after typeFailAfter queries in
	// a row that went unanswered, or after one that came back without the
	// tunnel's records (a censor's answer). A type it has carried before
	// takes typeFailAfterCarried unanswered queries in a row: on a lossy
	// network a few in a row are lost by chance. The roomier type is
	// tried again with one query after betterAfter, then after twice as
	// long each time it fails, up to betterAtMost.
	typeFailAfter        = 3
	typeFailAfterCarried = 12
	betterAfter          = 5 * time.Minute
	betterAtMost         = time.Hour

	// Where no rate is set, each resolver's own is found: it starts at
	// startRate queries a second, grows while more is asked of it than
	// it may take, and shrinks when, near it, more than its usual share
	// of queries go unanswered (a resolver that limits drops). Looked at
	// every rateEvery.
	startRate = 50
	minRate   = 3
	maxRate   = 500
	rateEvery = 2 * time.Second
	// A query counts as lost for the rate when unanswered after four
	// round trips, within these bounds.
	lateAtLeast = 300 * time.Millisecond
	lateAtMost  = 1500 * time.Millisecond
)

// resolver is one resolver and what the pool knows about it.
type resolver struct {
	endpoint Endpoint
	client   Client

	mu        sync.Mutex
	srtt      time.Duration // smoothed RTT; 0 until the first answer
	loss      float64       // smoothed share of queries without answer
	failures  int           // consecutive queries without answer
	deadUntil time.Time
	backoff   time.Duration
	sent      uint64
	answered  uint64
	cover     uint64 // cover lookups sent

	tokens   float64 // queries the rate limit still allows
	refilled time.Time

	// The rate found for it, where none is set, and what was seen since
	// it was last looked at: queries sent, unanswered, and held back by
	// the rate.
	limit                        float64
	winSent, winLost, winLimited int
	baseLoss                     float64
	// After a cut: windows to wait, and the answers in the one before.
	cutWait     int
	cutAnswered float64

	// rec is the record type it is asked in, as an index into the pool's
	// types; recFails counts the queries in it in a row that came to
	// nothing. A query in the roomier type is tried at betterAt (trying
	// while it is under way), betterWait being the wait after that.
	rec        int
	recFails   int
	carried    uint8 // types (by index, as bits) it has carried
	betterAt   time.Time
	betterWait time.Duration
	trying     bool

	// off leaves it out: the user does not want it asked.
	off bool
}

// allow takes one query out of the resolver's rate limit of rate queries
// per second, with bursts of up to a second's worth. It reports whether
// the query may go; a rate of zero allows everything.
func (r *resolver) allow(now time.Time, fixed int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	rate := float64(fixed)
	if fixed <= 0 {
		rate = r.limit
	}
	if rate <= 0 {
		return true
	}
	if r.refilled.IsZero() {
		r.tokens = rate
	} else {
		r.tokens = min(rate, r.tokens+now.Sub(r.refilled).Seconds()*rate)
	}
	r.refilled = now
	if r.tokens < 1 {
		r.winLimited++
		return false
	}
	r.tokens--
	return true
}

// adjust looks at what was seen since the last time and moves the rate
// found for the resolver. Near the rate, when more queries than usual go
// unanswered, it cuts the rate; the window after next tells whether that
// was right: a resolver that limits answers as many at the lower rate,
// while on a lossy network the cut only cost answers, so it is undone
// and that loss taken as the usual one.
func (r *resolver) adjust() {
	r.mu.Lock()
	defer r.mu.Unlock()
	sent, lost, limited := r.winSent, r.winLost, r.winLimited
	r.winSent, r.winLost, r.winLimited = 0, 0, 0
	if r.limit <= 0 {
		return
	}
	grow := func() {
		if limited > 0 {
			r.limit = min(maxRate, r.limit*1.5+1)
		}
	}
	lost = min(lost, sent)
	if r.cutWait > 0 {
		r.cutWait-- // what was sent before the cut still comes in
		return
	}
	if sent < 8 {
		grow()
		return
	}
	loss := float64(lost) / float64(sent)
	answered := float64(sent - lost)
	if r.cutAnswered > 0 {
		before := r.cutAnswered
		r.cutAnswered = 0
		if answered < 0.85*before {
			r.baseLoss = loss
			r.limit = min(maxRate, r.limit/0.7)
			return
		}
	}
	near := float64(sent) >= 0.7*r.limit*rateEvery.Seconds()
	if near && loss > r.baseLoss+0.15 {
		r.cutAnswered = answered
		r.cutWait = 1
		r.limit = max(minRate, r.limit*0.7)
		return
	}
	switch {
	case loss < r.baseLoss:
		r.baseLoss = (r.baseLoss + loss) / 2
	case !near:
		r.baseLoss = 0.8*r.baseLoss + 0.2*loss
	}
	grow()
}

// lateAfter is how long an answer may take before it counts as lost for
// the rate found: several times the resolver's round trip, so that the
// rate hears of losses well before the query's own timeout.
func (r *resolver) lateAfter() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.srtt == 0 {
		return lateAtMost
	}
	return min(lateAtMost, max(lateAtLeast, 4*r.srtt))
}

// typeFor is the record type to ask the resolver in now, for a query the
// wire asked in type asked: its own, or the roomier one when it is time to
// try that, but never roomier than asked: a wire that asks in a less roomy
// type than the roomiest (before the server has answered, so that the
// server sizes its packets for every resolver) is asked in that type.
func (r *resolver) typeFor(now time.Time, types []dnsmessage.Type, asked dnsmessage.Type) dnsmessage.Type {
	i := slices.Index(types, asked)
	if i < 0 {
		return asked
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if i > r.rec {
		return asked
	}
	if r.rec > 0 && r.rec-1 >= i && !r.trying && !now.Before(r.betterAt) {
		r.trying = true
		return types[r.rec-1]
	}
	return types[r.rec]
}

// missed records a query in type t that came to nothing: unanswered, or
// answered without the tunnel's records (answered). It reports whether that counts
// against the resolver's health: not when it was a try of a roomier type,
// a query in a type it is no longer asked in, or the one that moves it to
// a less roomy type.
func (r *resolver) missed(t dnsmessage.Type, types []dnsmessage.Type, answered bool, now time.Time, log *slog.Logger) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.trying && r.rec > 0 && t == types[r.rec-1]:
		r.trying = false
		r.betterWait = min(max(2*r.betterWait, betterAfter), betterAtMost)
		r.betterAt = now.Add(r.betterWait)
		return false
	case slices.Index(types, t) > r.rec:
		// Asked in a less roomy type than its own, as the wire asks
		// before the server has answered: that is the type it is
		// tried in now.
		r.rec, r.recFails = slices.Index(types, t), 0
	case t != types[r.rec]:
		return false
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
	if r.recFails < limit || r.rec == len(types)-1 {
		return true
	}
	r.rec++
	r.recFails, r.failures = 0, 0
	r.betterWait = betterAfter
	r.betterAt = now.Add(r.betterWait)
	log.Info("resolver does not carry this record type; asking it in another", "resolver", r.endpoint.String(),
		"from", typeName(types[r.rec-1]), "to", typeName(types[r.rec]))
	return false
}

// held records a query in type t that came back with the tunnel's records.
func (r *resolver) held(t dnsmessage.Type, types []dnsmessage.Type, log *slog.Logger) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.trying && r.rec > 0 && t == types[r.rec-1]:
		r.trying = false
		r.rec--
		r.recFails = 0
		r.carried |= 1 << r.rec
		r.betterWait = betterAfter
		r.betterAt = time.Now().Add(r.betterWait)
		log.Info("resolver carries a roomier record type again", "resolver", r.endpoint.String(), "type", typeName(t))
	case t == types[r.rec]:
		r.recFails = 0
		r.carried |= 1 << r.rec
	case slices.Index(types, t) > r.rec:
		r.carried |= 1 << slices.Index(types, t)
	}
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

func (r *resolver) usable(now time.Time) bool {
	return r.failures < deadAfter || !now.Before(r.deadUntil)
}

// success records an answer. It returns true if the resolver was dead.
func (r *resolver) success(rtt time.Duration) (revived bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	revived = r.failures >= deadAfter
	if r.srtt == 0 {
		r.srtt = rtt
	} else {
		r.srtt += (rtt - r.srtt) / 8
	}
	r.loss *= 0.9
	r.failures = 0
	r.backoff = 0
	r.answered++
	return revived
}

// failure records a query without answer. It returns true when the
// resolver has just been set aside.
func (r *resolver) failure(now time.Time, minBackoff, maxBackoff time.Duration) (died bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loss = r.loss*0.9 + 0.1
	r.failures++
	if r.failures < deadAfter {
		return false
	}
	if r.backoff == 0 {
		r.backoff = minBackoff
	} else {
		r.backoff = min(r.backoff*2, maxBackoff)
	}
	r.deadUntil = now.Add(r.backoff)
	return r.failures == deadAfter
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
	// ("txt", "aaaa", "a"), and Rate the queries a second found for it
	// (0 where a rate is set).
	Record string
	Rate   float64
	// Off is that it is left out.
	Off bool
}

// poolConfig is what a pool needs besides its resolvers.
type poolConfig struct {
	// fanout sends every query to this many resolvers at once.
	fanout int
	// timeout is how long a query waits for its answer.
	timeout time.Duration
	// rate limits the queries per second sent to each resolver; zero
	// means no limit.
	rate int
	// cover, if set, adds cover traffic.
	cover   *coverConfig
	options Options
	log     *slog.Logger
	// records are the record types resolvers start in, by resolver, as
	// remembered from before ("txt", "aaaa", "a").
	records map[string]string
}

// pool is the link returned by DNS.OpenLink: every written message is a
// query sent to the best resolvers, each over its own transport; matching
// answers are returned by ReadFrom in arrival order.
type pool struct {
	rmu        sync.Mutex
	resolvers  []*resolver
	hints      map[string]string
	types      []dnsmessage.Type // nil: as the wire asks
	valid      func([]byte) bool
	fanout     int
	timeout    time.Duration
	rate       int
	cover      *coverConfig
	minBackoff time.Duration
	maxBackoff time.Duration
	explore    int // one query in this many explores
	log        *slog.Logger
	options    Options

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

func newPool(endpoints []Endpoint, cfg poolConfig) *pool {
	p := &pool{
		fanout:       min(max(cfg.fanout, 1), len(endpoints)),
		timeout:      cfg.timeout,
		rate:         cfg.rate,
		cover:        cfg.cover,
		minBackoff:   minBackoff,
		maxBackoff:   maxBackoff,
		explore:      exploreOneIn,
		log:          cfg.log,
		responses:    make(chan []byte, responseQueue),
		slots:        make(chan struct{}, maxInFlight),
		readDeadline: deadline.New(),
	}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.options = cfg.options
	p.add(endpoints, cfg.records)
	if p.cover != nil {
		p.spawn(p.coverLoop)
	}
	if p.rate <= 0 {
		p.spawn(p.rateLoop)
	}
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
	for _, e := range endpoints {
		if have[e] {
			continue
		}
		have[e] = true
		r := &resolver{endpoint: e, client: NewClient(e, p.options)}
		if p.rate <= 0 {
			r.limit = startRate
		}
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

// rateLoop moves the rates found for the resolvers.
func (p *pool) rateLoop() {
	t := time.NewTicker(rateEvery)
	defer t.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-t.C:
			for _, r := range p.list() {
				r.adjust()
			}
		}
	}
}

// pick chooses up to n distinct resolvers; fewer, or none, when the rate
// limits leave no more. Among usable ones it repeatedly takes
// the better of two at random ("power of two choices"), which favours good
// resolvers without sending everything to one; now and then the first is
// taken at random instead, to explore. When none is usable, the one whose
// back-off ends first is probed.
func (p *pool) pick(n int, now time.Time) []*resolver {
	all := p.inUse()
	if len(all) == 0 {
		return nil
	}
	var cands []*resolver
	for _, r := range all {
		r.mu.Lock()
		ok := r.usable(now)
		r.mu.Unlock()
		if ok {
			cands = append(cands, r)
		}
	}
	if len(cands) == 0 {
		var soonest *resolver
		var at time.Time
		for _, r := range all {
			r.mu.Lock()
			until := r.deadUntil
			r.mu.Unlock()
			if soonest == nil || until.Before(at) {
				soonest, at = r, until
			}
		}
		if !soonest.allow(now, p.rate) {
			return nil
		}
		return []*resolver{soonest}
	}

	picked := make([]*resolver, 0, n)
	exploring := rand.IntN(p.explore) == 0
	for len(picked) < n && len(cands) > 0 {
		i := rand.IntN(len(cands))
		if len(cands) > 1 && !(exploring && len(picked) == 0) {
			j := rand.IntN(len(cands) - 1)
			if j >= i {
				j++
			}
			cands[i].mu.Lock()
			si := cands[i].score()
			cands[i].mu.Unlock()
			cands[j].mu.Lock()
			sj := cands[j].score()
			cands[j].mu.Unlock()
			if sj < si {
				i = j
			}
		}
		if cands[i].allow(now, p.rate) {
			picked = append(picked, cands[i])
		}
		cands = append(cands[:i], cands[i+1:]...)
	}
	return picked
}

// WriteTo sends msg as a query to the chosen resolvers. It never blocks.
func (p *pool) WriteTo(msg []byte, _ net.Addr) (int, error) {
	if p.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	q, err := parseQuestion(msg)
	if err != nil {
		return 0, err
	}
	p.rmu.Lock()
	types := p.types
	p.rmu.Unlock()
	now := time.Now()
	for _, r := range p.pick(p.fanout, now) {
		t := q.typ
		query := append([]byte(nil), msg...)
		if len(types) > 1 {
			if t = r.typeFor(now, types, q.typ); t != q.typ {
				query = withType(query, t)
			}
		}
		select {
		case p.slots <- struct{}{}:
		default:
			return len(msg), nil // too many queries in flight: drop
		}
		started := p.spawn(func() {
			defer func() { <-p.slots }()
			p.query(r, query, t, types)
		})
		if !started {
			<-p.slots
			return 0, net.ErrClosed
		}
	}
	return len(msg), nil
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

func (p *pool) query(r *resolver, msg []byte, t dnsmessage.Type, types []dnsmessage.Type) {
	ctx, cancel := context.WithTimeout(p.ctx, p.timeout)
	defer cancel()

	r.mu.Lock()
	r.sent++
	r.winSent++
	r.mu.Unlock()
	late := time.AfterFunc(r.lateAfter(), func() {
		r.mu.Lock()
		// A query in a type the resolver has not carried says nothing
		// of its rate: the type may be what is not let through.
		if len(types) < 2 || r.carriedType(t, types) {
			r.winLost++
		}
		r.mu.Unlock()
	})

	resp, rtt, err := r.client.Exchange(ctx, msg)
	late.Stop()
	if err != nil {
		if p.ctx.Err() != nil {
			return // closed under us; not the resolver's fault
		}
		if len(types) > 1 && !r.missed(t, types, false, time.Now(), p.log) {
			return
		}
		if r.failure(time.Now(), p.minBackoff, p.maxBackoff) {
			p.log.Info("resolver not answering; setting it aside", "resolver", r.endpoint.String(), "err", err)
		}
		return
	}
	p.rmu.Lock()
	valid := p.valid
	p.rmu.Unlock()
	if valid != nil && !valid(resp) {
		// It answered, but not with the tunnel: a censor's answer, or
		// the type is not let through.
		if len(types) > 1 && !r.missed(t, types, true, time.Now(), p.log) {
			return
		}
		if r.failure(time.Now(), p.minBackoff, p.maxBackoff) {
			p.log.Info("resolver answers without the tunnel; setting it aside", "resolver", r.endpoint.String(), "type", typeName(t))
		}
		return
	}
	if len(types) > 1 {
		r.held(t, types, p.log)
	}
	if r.success(rtt) {
		p.log.Info("resolver answering again", "resolver", r.endpoint.String())
	}
	select {
	case p.responses <- resp:
	default:
	}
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
		r.mu.Lock()
		st := ResolverStats{
			Endpoint: r.endpoint, RTT: r.srtt, Loss: r.loss, Alive: r.usable(now),
			Sent: r.sent, Answered: r.answered, Cover: r.cover, Rate: r.limit, Off: r.off,
		}
		if len(types) > 0 {
			st.Record = typeName(types[r.rec])
		}
		r.mu.Unlock()
		out = append(out, st)
	}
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
