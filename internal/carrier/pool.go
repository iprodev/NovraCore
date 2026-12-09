// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/deadline"
	"github.com/iprodev/novracore/internal/transport"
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
}

// allow takes one query out of the resolver's rate limit of rate queries
// per second, with bursts of up to a second's worth. It reports whether
// the query may go; a rate of zero allows everything.
func (r *resolver) allow(now time.Time, rate int) bool {
	if rate <= 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refilled.IsZero() {
		r.tokens = float64(rate)
	} else {
		r.tokens = min(float64(rate), r.tokens+now.Sub(r.refilled).Seconds()*float64(rate))
	}
	r.refilled = now
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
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
}

// pool is the link returned by DNS.OpenLink: every written message is a
// query sent to the best resolvers, each over its own transport; matching
// answers are returned by ReadFrom in arrival order.
type pool struct {
	resolvers  []*resolver
	fanout     int
	timeout    time.Duration
	rate       int
	cover      *coverConfig
	minBackoff time.Duration
	maxBackoff time.Duration
	explore    int // one query in this many explores
	log        *slog.Logger

	responses chan []byte
	slots     chan struct{}

	ctx    context.Context // done when the pool is closed
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool

	closeOnce    sync.Once
	wg           sync.WaitGroup
	readDeadline *deadline.Deadline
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
	for _, e := range endpoints {
		p.resolvers = append(p.resolvers, &resolver{endpoint: e, client: NewClient(e, cfg.options)})
	}
	if p.cover != nil {
		p.spawn(p.coverLoop)
	}
	return p
}

// pick chooses up to n distinct resolvers; fewer, or none, when the rate
// limits leave no more. Among usable ones it repeatedly takes
// the better of two at random ("power of two choices"), which favours good
// resolvers without sending everything to one; now and then the first is
// taken at random instead, to explore. When none is usable, the one whose
// back-off ends first is probed.
func (p *pool) pick(n int, now time.Time) []*resolver {
	var cands []*resolver
	for _, r := range p.resolvers {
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
		for _, r := range p.resolvers {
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
	if _, err := parseQuestion(msg); err != nil {
		return 0, err
	}
	query := append([]byte(nil), msg...)
	for _, r := range p.pick(p.fanout, time.Now()) {
		select {
		case p.slots <- struct{}{}:
		default:
			return len(msg), nil // too many queries in flight: drop
		}
		started := p.spawn(func() {
			defer func() { <-p.slots }()
			p.query(r, query)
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

func (p *pool) query(r *resolver, msg []byte) {
	ctx, cancel := context.WithTimeout(p.ctx, p.timeout)
	defer cancel()

	r.mu.Lock()
	r.sent++
	r.mu.Unlock()

	resp, rtt, err := r.client.Exchange(ctx, msg)
	if err != nil {
		if p.ctx.Err() != nil {
			return // closed under us; not the resolver's fault
		}
		if r.failure(time.Now(), p.minBackoff, p.maxBackoff) {
			p.log.Info("resolver not answering; setting it aside", "resolver", r.endpoint.String(), "err", err)
		}
		return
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
		for _, r := range p.resolvers {
			r.client.Close()
		}
	})
	return nil
}

// Stats reports the health of every resolver.
func (p *pool) Stats() []ResolverStats {
	now := time.Now()
	out := make([]ResolverStats, 0, len(p.resolvers))
	for _, r := range p.resolvers {
		r.mu.Lock()
		out = append(out, ResolverStats{
			Endpoint: r.endpoint, RTT: r.srtt, Loss: r.loss, Alive: r.usable(now),
			Sent: r.sent, Answered: r.answered, Cover: r.cover,
		})
		r.mu.Unlock()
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
