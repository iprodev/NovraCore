// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// Observatory has the server ask for a page through outbounds all the time, as Xray's
// observatory does: whether an answer comes, and how soon, is what balancers go by.
type Observatory struct {
	// SubjectSelector are the outbounds it tries: those whose tags begin with one of
	// these. OutboundDirect may be one of them.
	SubjectSelector []string `json:"subject_selector"`
	// ProbeURL is the page; DefaultProbeURL if empty. Any answer is one.
	ProbeURL string `json:"probe_url,omitempty"`
	// ProbeInterval is the time between two probes, "10s" if empty: after each
	// outbound's, or, with EnableConcurrency, after those of all, which are at once
	// then.
	ProbeInterval     string `json:"probe_interval,omitempty"`
	EnableConcurrency bool   `json:"enable_concurrency,omitempty"`
}

// BurstObservatory tries outbounds as Observatory does, but each at random times, and goes
// by the last few probes and not by the last alone: Xray's burstObservatory.
type BurstObservatory struct {
	SubjectSelector []string   `json:"subject_selector"`
	PingConfig      PingConfig `json:"ping_config,omitzero"`
}

// PingConfig says how a BurstObservatory tries an outbound.
type PingConfig struct {
	// Destination is the page it asks for; DefaultPingURL if empty.
	Destination string `json:"destination,omitempty"`
	// Connectivity, if set, is a page the server asks for by itself when a probe
	// fails. Where that fails too it is the server's own line that does, and the probe
	// does not count.
	Connectivity string `json:"connectivity,omitempty"`
	// Interval is the time between two probes of an outbound, on average: "1m" if
	// empty, and never under 10 seconds. Sampling is how many of the last count (10 if
	// 0): an outbound is dead once all of them failed, and alive with one that did not.
	Interval string `json:"interval,omitempty"`
	Sampling int    `json:"sampling,omitempty"`
	// Timeout is how long an answer may take ("5s" if empty).
	Timeout string `json:"timeout,omitempty"`
	// HTTPMethod is HEAD if empty.
	HTTPMethod string `json:"http_method,omitempty"`
}

// The pages that are asked for, as in Xray.
const (
	DefaultProbeURL = "https://www.google.com/generate_204"
	DefaultPingURL  = "https://connectivitycheck.gstatic.com/generate_204"
)

const (
	// leastPing is the shortest interval of a BurstObservatory.
	leastPingInterval = 10 * time.Second
	maxSampling       = 100
	// probeTime is how long an answer may take an Observatory.
	probeTime = 5 * time.Second
)

// plan is what an observatory does, as a routing says.
type plan struct {
	kind      string // "observatory" or "burst_observatory"
	outbounds []Outbound
	url       string
	method    string
	timeout   time.Duration
	interval  time.Duration
	together  bool
	// connectivity and sampling are a burst's.
	connectivity string
	sampling     int
}

// planOf returns what r has tried, nil for nothing.
func planOf(r *Routing) (*plan, error) {
	o, b := r.Observatory, r.BurstObservatory
	var p plan
	var err error
	var subjects []string
	switch {
	case o == nil && b == nil:
		return nil, nil
	case o != nil && b != nil:
		return nil, errors.New("observatory, burst_observatory: one of the two")
	case o != nil:
		p = plan{kind: "observatory", url: cmp.Or(o.ProbeURL, DefaultProbeURL), method: http.MethodGet, timeout: probeTime, together: o.EnableConcurrency}
		subjects = o.SubjectSelector
		if p.interval, err = timeOf(o.ProbeInterval, 10*time.Second); err == nil && p.interval < time.Second {
			err = errors.New("a second at least")
		}
		if err != nil {
			return nil, fmt.Errorf("observatory: probe_interval: %w", err)
		}
		if err := checkURL(p.url); err != nil {
			return nil, fmt.Errorf("observatory: probe_url: %w", err)
		}
	default:
		c := b.PingConfig
		p = plan{kind: "burst_observatory", url: cmp.Or(c.Destination, DefaultPingURL), method: strings.ToUpper(cmp.Or(c.HTTPMethod, http.MethodHead)), connectivity: c.Connectivity, sampling: cmp.Or(c.Sampling, 10)}
		subjects = b.SubjectSelector
		bad := func(what string, err error) (*plan, error) {
			return nil, fmt.Errorf("burst_observatory: ping_config: %s: %w", what, err)
		}
		if p.interval, err = timeOf(c.Interval, time.Minute); err != nil {
			return bad("interval", err)
		}
		p.interval = max(p.interval, leastPingInterval)
		if p.timeout, err = timeOf(c.Timeout, 5*time.Second); err != nil || p.timeout <= 0 {
			return bad("timeout", cmp.Or(err, errors.New("above 0")))
		}
		if p.sampling < 1 || p.sampling > maxSampling {
			return bad("sampling", fmt.Errorf("from 1 to %d", maxSampling))
		}
		if err := checkURL(p.url); err != nil {
			return bad("destination", err)
		}
		if p.connectivity != "" {
			if err := checkURL(p.connectivity); err != nil {
				return bad("connectivity", err)
			}
		}
		if strings.Trim(p.method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
			return bad("http_method", fmt.Errorf("%q is not a method", c.HTTPMethod))
		}
	}
	if len(subjects) == 0 || slices.Contains(subjects, "") {
		return nil, fmt.Errorf("%s: subject_selector: the tags of outbounds, or how they begin", p.kind)
	}
	for _, tag := range r.selected(subjects) {
		o := Outbound{Tag: tag}
		for _, one := range r.Outbounds {
			if one.Tag == tag {
				o = one
			}
		}
		p.outbounds = append(p.outbounds, o)
	}
	if len(p.outbounds) == 0 {
		return nil, fmt.Errorf("%s: subject_selector: no outbound's tag begins with %s", p.kind, strings.Join(subjects, ", "))
	}
	return &p, nil
}

func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%q is not an http or https address", s)
	}
	return nil
}

// sight is what is known of an outbound that is tried.
type sight struct {
	alive bool
	// delay is how long its answers take: the last, or, in bursts, the average.
	delay time.Duration
	// deviation is how much that time differs; all and fail are how many probes count,
	// and how many of them failed; least and most, the shortest and the longest answer.
	deviation, least, most time.Duration
	all, fail              int
	tried, answered        time.Time
	err                    string
}

// probe is how one try went; took is 0 where no answer came.
type probe struct {
	at   time.Time
	took time.Duration
}

// observatory tries the outbounds a routing says to watch, while the server runs, and
// knows how they do.
type observatory struct {
	log *slog.Logger
	now func() time.Time

	mu     sync.Mutex
	ctx    context.Context // while the server runs
	plan   *plan
	stop   context.CancelFunc // of what goes on
	sights map[string]*sight  // by tag
	probes map[string][]probe // in bursts: the last ones, the oldest first
}

func newObservatory(log *slog.Logger, now func() time.Time) *observatory {
	return &observatory{log: log, now: now, sights: map[string]*sight{}, probes: map[string][]probe{}}
}

// sight returns what is known of an outbound, nil where nothing is.
func (o *observatory) sight(tag string) *sight {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.sights[tag]
}

// run has it try while ctx lasts.
func (o *observatory) run(ctx context.Context) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ctx = ctx
	o.start()
}

// follow has it do as p says from now on. The same as before goes on as it is; else what is
// known of the outbounds that are tried the same way stays, until they were tried again.
func (o *observatory) follow(p *plan) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if reflect.DeepEqual(o.plan, p) {
		return
	}
	if o.stop != nil {
		o.stop()
		o.stop = nil
	}
	same := func(tag string) bool {
		if o.plan == nil || p == nil || o.plan.kind != p.kind || o.plan.url != p.url || o.plan.method != p.method {
			return false
		}
		one := func(out Outbound) bool { return out.Tag == tag }
		i, j := slices.IndexFunc(o.plan.outbounds, one), slices.IndexFunc(p.outbounds, one)
		return i >= 0 && j >= 0 && reflect.DeepEqual(o.plan.outbounds[i], p.outbounds[j])
	}
	for tag := range o.sights {
		if !same(tag) {
			delete(o.sights, tag)
			delete(o.probes, tag)
		}
	}
	o.plan = p
	o.start()
}

// start begins what the plan says. Called with o.mu held.
func (o *observatory) start() {
	if o.ctx == nil || o.plan == nil || o.stop != nil {
		return
	}
	ctx, stop := context.WithCancel(o.ctx)
	o.stop = stop
	go o.watch(ctx, o.plan)
}

// watch tries the outbounds of p until ctx ends: all of them at once first, for something to
// be known soon.
func (o *observatory) watch(ctx context.Context, p *plan) {
	try := func(out Outbound) { o.put(ctx, p, out.Tag, o.probe(ctx, p, out)) }
	all := func() {
		var wg sync.WaitGroup
		for _, out := range p.outbounds {
			wg.Go(func() { try(out) })
		}
		wg.Wait()
	}
	all()
	for ctx.Err() == nil {
		switch {
		case p.kind == "burst_observatory":
			o.burst(ctx, p, try)
		case p.together:
			if wait(ctx, p.interval) {
				all()
			}
		default:
			for _, out := range p.outbounds {
				if wait(ctx, p.interval) {
					try(out)
				}
			}
		}
	}
}

// burst tries each outbound as often as counts, at random times within as many intervals, and
// returns when those are over.
func (o *observatory) burst(ctx context.Context, p *plan, try func(Outbound)) {
	type due struct {
		after time.Duration
		out   Outbound
	}
	var all []due
	cycle := p.interval * time.Duration(p.sampling)
	for _, out := range p.outbounds {
		for range p.sampling {
			all = append(all, due{rand.N(cycle), out})
		}
	}
	slices.SortFunc(all, func(x, y due) int { return cmp.Compare(x.after, y.after) })
	began := time.Now()
	for _, d := range all {
		if !wait(ctx, d.after-time.Since(began)) {
			return
		}
		go try(d.out)
	}
	wait(ctx, cycle-time.Since(began))
}

// wait waits for d, and returns false once ctx ended.
func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// errOwnLine is a probe that failed while the server's own line did.
var errOwnLine = errors.New("the server's own line does not answer")

// result is how a probe went.
type result struct {
	took time.Duration
	err  error
}

// probe asks for the page through an outbound.
func (o *observatory) probe(ctx context.Context, p *plan, out Outbound) result {
	took, err := askPage(ctx, dialerOf(out), p.method, p.url, p.timeout)
	if err != nil && p.connectivity != "" && ctx.Err() == nil {
		if _, own := askPage(ctx, dialerOf(Outbound{Tag: OutboundDirect}), p.method, p.connectivity, p.timeout); own != nil {
			err = errOwnLine
		}
	}
	return result{took, err}
}

// dialerOf returns what reaches an address through an outbound.
func dialerOf(out Outbound) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if out.Tag == OutboundDirect {
		return (&net.Dialer{}).DialContext
	}
	through := newPool(out, nil)
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		dst, err := transport.ParseAddress(addr)
		if err != nil {
			return nil, err
		}
		return through.dialStream(ctx, dst, connectTime)
	}
}

// askPage asks for a page and returns how long the answer took. Any answer is one.
func askPage(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), method, page string, within time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, page, nil)
	if err != nil {
		return 0, err
	}
	t := &http.Transport{DisableKeepAlives: true, DialContext: dial, TLSHandshakeTimeout: within}
	defer t.CloseIdleConnections()
	client := &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	began := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		var of *url.Error
		if errors.As(err, &of) {
			err = of.Err
		}
		return 0, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)); err != nil {
		return 0, err
	}
	return max(time.Since(began), 1), nil
}

// put takes how a probe went into account.
func (o *observatory) put(ctx context.Context, p *plan, tag string, r result) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if ctx.Err() != nil || errors.Is(r.err, errOwnLine) {
		return
	}
	now := o.now()
	before := o.sights[tag]
	s := &sight{tried: now, answered: now, alive: r.err == nil, delay: r.took, deviation: r.took, least: r.took, most: r.took, all: 1}
	if r.err != nil {
		s.err, s.fail, s.answered = r.err.Error(), 1, time.Time{}
		if before != nil {
			s.answered = before.answered
		}
	}
	if p.kind == "burst_observatory" {
		last := append(o.probes[tag], probe{now, r.took})
		// Each cycle has its probes at times of its own: those of two may count.
		old := now.Add(-2 * p.interval * time.Duration(p.sampling))
		last = slices.DeleteFunc(last, func(l probe) bool { return l.at.Before(old) })
		last = last[max(len(last)-p.sampling, 0):]
		o.probes[tag] = last
		s.sum(last)
	}
	o.sights[tag] = s
	switch {
	case !s.alive && (before == nil || before.alive):
		o.log.Warn("an outbound of the routing does not answer", "outbound", tag, "err", s.err)
	case s.alive && before != nil && !before.alive:
		o.log.Info("an outbound of the routing answers again", "outbound", tag, "delay", s.delay.Round(time.Millisecond))
	}
}

// sum makes of the last probes what is known of an outbound.
func (s *sight) sum(last []probe) {
	s.all, s.fail, s.delay, s.deviation, s.least, s.most = len(last), 0, 0, 0, 0, 0
	var sum time.Duration
	for _, l := range last {
		if l.took == 0 {
			s.fail++
			continue
		}
		sum += l.took
		s.most = max(s.most, l.took)
		if s.least == 0 || l.took < s.least {
			s.least = l.took
		}
	}
	n := s.all - s.fail
	if s.alive = n > 0; !s.alive {
		return
	}
	s.delay = sum / time.Duration(n)
	if n == 1 {
		// Nothing to compare it with: half of it, or one that was tried once would
		// look the steadiest of all.
		s.deviation = s.delay / 2
		return
	}
	var squares float64
	for _, l := range last {
		if l.took > 0 {
			squares += math.Pow(float64(l.took-s.delay), 2)
		}
	}
	s.deviation = time.Duration(math.Sqrt(squares / float64(n)))
}

// ObservatoryView is what an observatory sees, and what balancers make of it.
type ObservatoryView struct {
	// Kind is "observatory", "burst_observatory", or "" where there is none.
	Kind string `json:"kind"`
	// Outbounds are those that are tried.
	Outbounds []ObservedOutbound `json:"outbounds"`
	Balancers []BalancerView     `json:"balancers"`
}

// ObservedOutbound is how an outbound does.
type ObservedOutbound struct {
	Tag string `json:"tag"`
	// Tried says that it was tried already; what follows says nothing until then.
	Tried bool `json:"tried"`
	Alive bool `json:"alive"`
	// DelayMS is how long its answers take, in milliseconds: the last one, or, in
	// bursts, the average.
	DelayMS float64 `json:"delay_ms,omitempty"`
	// LastTry and LastSeen are when it was tried last, and when it answered last.
	LastTry  time.Time `json:"last_try,omitzero"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	// Error is why the last probe failed, if it did.
	Error string `json:"error,omitempty"`
	// Pings are the last probes of a BurstObservatory together.
	Pings *Pings `json:"pings,omitempty"`
}

// Pings are the last probes of an outbound: how many, how many failed, and, in
// milliseconds, the standard deviation of the others, the shortest and the longest.
type Pings struct {
	All         int     `json:"all"`
	Fail        int     `json:"fail"`
	DeviationMS float64 `json:"deviation_ms"`
	MinMS       float64 `json:"min_ms"`
	MaxMS       float64 `json:"max_ms"`
}

// BalancerView is what a balancer does now.
type BalancerView struct {
	Tag string `json:"tag"`
	// Outbounds are those it chooses among, and Now those of them that take the next
	// connections. Where that is none, they go to Fallback.
	Outbounds []string `json:"outbounds"`
	Now       []string `json:"now"`
	Fallback  string   `json:"fallback,omitempty"`
}

// Observatory says how the outbounds do that the routing has tried, and where its balancers
// send connections.
func (s *Server) Observatory() ObservatoryView {
	view := ObservatoryView{Outbounds: []ObservedOutbound{}, Balancers: []BalancerView{}}
	ms := func(d time.Duration) float64 { return math.Round(float64(d)/1e5) / 10 }
	o := s.observatory
	o.mu.Lock()
	if p := o.plan; p != nil {
		view.Kind = p.kind
		for _, out := range p.outbounds {
			one := ObservedOutbound{Tag: out.Tag}
			if at := o.sights[out.Tag]; at != nil {
				one = ObservedOutbound{Tag: out.Tag, Tried: true, Alive: at.alive, LastTry: at.tried, LastSeen: at.answered, Error: at.err}
				if at.alive {
					one.DelayMS = ms(at.delay)
				}
				if p.kind == "burst_observatory" {
					one.Pings = &Pings{All: at.all, Fail: at.fail, DeviationMS: ms(at.deviation), MinMS: ms(at.least), MaxMS: ms(at.most)}
				}
			}
			view.Outbounds = append(view.Outbounds, one)
		}
	}
	o.mu.Unlock()
	rt := s.routes.Load()
	if rt == nil {
		return view
	}
	for _, b := range s.Routing().Balancers {
		ready := rt.balancers[b.Tag]
		if ready == nil {
			continue
		}
		now := BalancerView{Tag: b.Tag, Outbounds: ready.tags, Now: ready.among("tcp", rt.seen, rt.rests)}
		if len(now.Now) == 0 {
			now.Now = []string{}
			now.Fallback = rt.to(b.Tag, "tcp").tag
		}
		view.Balancers = append(view.Balancers, now)
	}
	return view
}
