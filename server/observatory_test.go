// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// slowStreams is a proxy's network: each connection takes a while.
type slowStreams struct {
	countingStreams
	wait atomic.Int64
}

func (d *slowStreams) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	time.Sleep(time.Duration(d.wait.Load()))
	return d.countingStreams.DialStream(ctx, dst)
}

// aProxy is a SOCKS5 proxy that reaches everything at 127.0.0.1, by its port. stop turns it
// off, and start on again at the same address.
type aProxy struct {
	slowStreams
	packets   countingPackets
	noPackets atomic.Bool // it refuses to carry UDP
	addr      string
	stop      func()
	start     func()
}

func newProxy(t *testing.T) *aProxy {
	t.Helper()
	p := &aProxy{addr: "127.0.0.1:0"}
	p.start = func() {
		ln, err := net.Listen("tcp", p.addr)
		if err != nil {
			t.Fatal(err)
		}
		p.addr = ln.Addr().String()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			(&socks5.Server{Dialer: p, PacketDialer: &p.packets, Datagrams: func() bool { return !p.noPackets.Load() }}).Serve(ctx, ln)
			close(done)
		}()
		p.stop = sync.OnceFunc(func() { cancel(); <-done })
	}
	p.start()
	t.Cleanup(func() { p.stop() })
	return p
}

func (p *aProxy) as(tag string) Outbound {
	return Outbound{Tag: tag, Type: OutboundSOCKS5, Servers: []string{p.addr}}
}

// aPage is what is asked for; when was each time.
func aPage(t *testing.T) (url string, times func() []time.Time) {
	t.Helper()
	var mu sync.Mutex
	var all []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		all = append(all, time.Now())
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/generate_204", func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		return append([]time.Time{}, all...)
	}
}

func watching(t *testing.T, p *plan) *observatory {
	t.Helper()
	o := newObservatory(slog.New(slog.DiscardHandler), time.Now)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	o.follow(p)
	if o.sight("a") != nil {
		t.Error("it looked before the server ran")
	}
	o.run(ctx)
	return o
}

func TestObservatoriesAreChecked(t *testing.T) {
	w := []string{"w"}
	for name, c := range map[string]struct {
		o   *Observatory
		b   *BurstObservatory
		bad string
	}{
		"as it comes":            {&Observatory{SubjectSelector: w}, nil, ""},
		"a burst as it comes":    {nil, &BurstObservatory{SubjectSelector: w}, ""},
		"the server itself":      {&Observatory{SubjectSelector: []string{"direct"}, ProbeURL: "http://a.test/", ProbeInterval: "1m30s"}, nil, ""},
		"all of a burst":         {nil, &BurstObservatory{SubjectSelector: w, PingConfig: PingConfig{Destination: "http://a.test/", Connectivity: "http://b.test/", Interval: "20s", Sampling: 3, Timeout: "2s", HTTPMethod: "get"}}, ""},
		"both":                   {&Observatory{SubjectSelector: w}, &BurstObservatory{SubjectSelector: w}, "one of the two"},
		"nothing":                {&Observatory{}, nil, "observatory: subject_selector"},
		"nothing there":          {nil, &BurstObservatory{SubjectSelector: []string{"x"}}, "burst_observatory: subject_selector: no outbound's tag begins with x"},
		"no page":                {&Observatory{SubjectSelector: w, ProbeURL: "a.test"}, nil, "probe_url"},
		"no time":                {&Observatory{SubjectSelector: w, ProbeInterval: "10"}, nil, "probe_interval"},
		"all the time":           {&Observatory{SubjectSelector: w, ProbeInterval: "10ms"}, nil, "probe_interval"},
		"a burst with no time":   {nil, &BurstObservatory{SubjectSelector: w, PingConfig: PingConfig{Interval: "-1s"}}, "interval"},
		"a burst of too many":    {nil, &BurstObservatory{SubjectSelector: w, PingConfig: PingConfig{Sampling: 1000}}, "sampling"},
		"a burst with no wait":   {nil, &BurstObservatory{SubjectSelector: w, PingConfig: PingConfig{Timeout: "0s"}}, "timeout"},
		"a burst with no page":   {nil, &BurstObservatory{SubjectSelector: w, PingConfig: PingConfig{Destination: "ftp://a.test"}}, "destination"},
		"a burst's own line":     {nil, &BurstObservatory{SubjectSelector: w, PingConfig: PingConfig{Connectivity: "x"}}, "connectivity"},
		"a burst with no method": {nil, &BurstObservatory{SubjectSelector: w, PingConfig: PingConfig{HTTPMethod: "GET /"}}, "http_method"},
	} {
		r := Routing{Outbounds: poolOf("w1", "w2"), Observatory: c.o, BurstObservatory: c.b}
		if err := r.Validate(); (c.bad == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.bad) {
			t.Errorf("%s: %v", name, err)
		}
		if r.Plain() {
			t.Errorf("%s: it is taken for no routing", name)
		}
	}
	// What is not said is as Xray has it, and an interval of a burst's is 10 seconds at least.
	p, _ := planOf(&Routing{Outbounds: poolOf("w1"), BurstObservatory: &BurstObservatory{SubjectSelector: w}})
	if p.url != DefaultPingURL || p.method != "HEAD" || p.interval != time.Minute || p.sampling != 10 || p.timeout != 5*time.Second {
		t.Errorf("a burst as it comes: %+v", p)
	}
	p, _ = planOf(&Routing{Outbounds: poolOf("w1"), BurstObservatory: &BurstObservatory{SubjectSelector: w, PingConfig: PingConfig{Interval: "1s"}}})
	if p.interval != 10*time.Second {
		t.Errorf("a short interval: %v", p.interval)
	}
	p, _ = planOf(&Routing{Outbounds: poolOf("w1"), Observatory: &Observatory{SubjectSelector: w}})
	if p.url != DefaultProbeURL || p.method != "GET" || p.interval != 10*time.Second || p.together {
		t.Errorf("an observatory as it comes: %+v", p)
	}
}

// An observatory sees which outbounds answer, and how soon; and that one stops, and answers
// again.
func TestAnObservatorySees(t *testing.T) {
	quick, slow := newProxy(t), newProxy(t)
	slow.wait.Store(int64(60 * time.Millisecond))
	page, _ := aPage(t)
	gone := fmt.Sprintf("127.0.0.1:%d", freePort(t, false))
	o := watching(t, &plan{kind: "observatory", url: page, method: "GET", timeout: time.Second, interval: 30 * time.Millisecond, together: true,
		outbounds: []Outbound{quick.as("quick"), slow.as("slow"), {Tag: "gone", Type: OutboundSOCKS5, Servers: []string{gone}}, {Tag: OutboundDirect}}})
	waitFor(t, "all are seen", func() bool {
		return o.sight("quick") != nil && o.sight("slow") != nil && o.sight("gone") != nil && o.sight(OutboundDirect) != nil
	})
	q, s, g, d := o.sight("quick"), o.sight("slow"), o.sight("gone"), o.sight(OutboundDirect)
	if !q.alive || !s.alive || !d.alive || q.delay <= 0 || s.delay < 60*time.Millisecond || q.delay >= s.delay || q.answered.IsZero() {
		t.Errorf("quick %+v, slow %+v, direct %+v", q, s, d)
	}
	if g.alive || g.err == "" || !g.answered.IsZero() || g.tried.IsZero() {
		t.Errorf("one that is not there: %+v", g)
	}
	quick.stop()
	waitFor(t, "it stopped", func() bool { return !o.sight("quick").alive })
	if at := o.sight("quick"); at.answered.IsZero() || !at.answered.Before(at.tried) {
		t.Errorf("when it answered last: %+v", at)
	}
	quick.start()
	waitFor(t, "it answers again", func() bool { return o.sight("quick").alive })
}

// One after another, with the time between after each; but all at once first.
func TestAnObservatoryTakesItsTime(t *testing.T) {
	a, b := newProxy(t), newProxy(t)
	page, times := aPage(t)
	watching(t, &plan{kind: "observatory", url: page, method: "GET", timeout: time.Second, interval: 100 * time.Millisecond, outbounds: []Outbound{a.as("a"), b.as("b")}})
	waitFor(t, "it was asked for six times", func() bool { return len(times()) >= 6 })
	at := times()
	if at[1].Sub(at[0]) > 60*time.Millisecond {
		t.Errorf("the first two are %v apart", at[1].Sub(at[0]))
	}
	for i := 2; i < 6; i++ {
		if d := at[i].Sub(at[i-1]); d < 90*time.Millisecond {
			t.Errorf("number %d came after %v", i+1, d)
		}
	}
	if x, y := a.asked.Load(), b.asked.Load(); x < 3 || y < 3 || x+y > 8 {
		t.Errorf("asked %d and %d times", x, y)
	}
}

// A burst tries each outbound as often as it says in its time, and goes by the last ones
// together: one that answers once is alive.
func TestABurst(t *testing.T) {
	a := newProxy(t)
	page, times := aPage(t)
	p := &plan{kind: "burst_observatory", url: page, method: "HEAD", timeout: time.Second, interval: 40 * time.Millisecond, sampling: 5, outbounds: []Outbound{a.as("a")}}
	began := time.Now()
	o := watching(t, p)
	waitFor(t, "eleven probes", func() bool { return len(times()) >= 11 })
	if took := time.Since(began); took < 200*time.Millisecond || took > 900*time.Millisecond {
		t.Errorf("eleven probes took %v: five in 200 ms, and one before", took)
	}
	s := o.sight("a")
	if !s.alive || s.all < 1 || s.all > 5 || s.fail != 0 || s.delay <= 0 || s.least > s.delay || s.most < s.delay {
		t.Errorf("seen %+v", s)
	}
	a.stop()
	waitFor(t, "some fail", func() bool { return o.sight("a").fail > 0 })
	if s := o.sight("a"); s.fail < s.all && !s.alive {
		t.Errorf("dead with one that answered: %+v", s)
	}
	waitFor(t, "all failed", func() bool { s := o.sight("a"); return s.fail == s.all })
	if s := o.sight("a"); s.alive || s.err == "" {
		t.Errorf("all failed: %+v", s)
	}
	a.start()
	waitFor(t, "one answered", func() bool { s := o.sight("a"); return s.alive })
}

func TestWhatABurstMakesOfItsProbes(t *testing.T) {
	now := time.Now()
	probes := func(ms ...int) (out []probe) {
		for _, n := range ms {
			out = append(out, probe{now, time.Duration(n) * time.Millisecond})
		}
		return out
	}
	for name, c := range map[string]struct {
		last             []probe
		alive            bool
		all, fail        int
		delay, deviation float64
	}{
		"three":           {probes(10, 20, 30), true, 3, 0, 20, 8.165},
		"one that failed": {probes(10, 0, 30), true, 3, 1, 20, 10},
		"one alone":       {probes(40), true, 1, 0, 40, 20},
		"all failed":      {probes(0, 0), false, 2, 2, 0, 0},
	} {
		var s sight
		s.sum(c.last)
		ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
		if s.alive != c.alive || s.all != c.all || s.fail != c.fail || math.Abs(ms(s.delay)-c.delay) > 0.01 || math.Abs(ms(s.deviation)-c.deviation) > 0.01 {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

// A probe that fails while the server's own line does says nothing of the outbound.
func TestTheServersOwnLine(t *testing.T) {
	page, _ := aPage(t)
	gone := fmt.Sprintf("127.0.0.1:%d", freePort(t, false))
	p := plan{kind: "burst_observatory", url: page, method: "GET", timeout: 300 * time.Millisecond, interval: 20 * time.Millisecond, sampling: 2,
		outbounds: []Outbound{{Tag: "gone", Type: OutboundSOCKS5, Servers: []string{gone}}}}
	down, up := p, p
	down.connectivity, up.connectivity = "http://"+gone+"/", page
	o := watching(t, &down)
	time.Sleep(200 * time.Millisecond)
	if s := o.sight("gone"); s != nil {
		t.Errorf("with the line down: %+v", s)
	}
	o.follow(&up)
	waitFor(t, "it is seen", func() bool { s := o.sight("gone"); return s != nil && !s.alive })
	if r := o.probe(context.Background(), &down, down.outbounds[0]); !errors.Is(r.err, errOwnLine) {
		t.Errorf("a probe: %v", r.err)
	}
}

// What is known of an outbound stays while it is tried the same way, whatever else changes.
func TestAnObservatoryGoesOn(t *testing.T) {
	a, b := newProxy(t), newProxy(t)
	page, _ := aPage(t)
	p := plan{kind: "observatory", url: page, method: "GET", timeout: time.Second, interval: time.Hour, together: true, outbounds: []Outbound{a.as("a"), b.as("b")}}
	o := watching(t, &p)
	waitFor(t, "both are seen", func() bool { return o.sight("a") != nil && o.sight("b") != nil })
	seen := o.sight("a")
	same := p
	same.outbounds = []Outbound{a.as("a"), b.as("b")}
	o.follow(&same)
	time.Sleep(50 * time.Millisecond)
	if o.sight("a") != seen || a.asked.Load() != 1 {
		t.Errorf("the same again: asked %d times", a.asked.Load())
	}
	// b is another's now, and a third comes.
	b2, c := newProxy(t), newProxy(t)
	b2.wait.Store(int64(100 * time.Millisecond))
	other := p
	other.outbounds = []Outbound{a.as("a"), b2.as("b"), c.as("c")}
	o.follow(&other)
	if o.sight("a") == nil || o.sight("b") != nil {
		t.Errorf("a %+v, b %+v", o.sight("a"), o.sight("b"))
	}
	waitFor(t, "all are seen", func() bool { return o.sight("b") != nil && o.sight("c") != nil })
	if b2.asked.Load() == 0 {
		t.Error("the new b was not asked")
	}
	o.follow(nil)
	if o.sight("a") != nil {
		t.Error("nothing is tried any more, and something is known")
	}
}

// What the API says of it all.
func TestTheObservatoryInTheAPI(t *testing.T) {
	quick, slow := newProxy(t), newProxy(t)
	slow.wait.Store(int64(80 * time.Millisecond))
	page, _ := aPage(t)
	gone := Outbound{Tag: "w-gone", Type: OutboundSOCKS5, Servers: []string{fmt.Sprintf("127.0.0.1:%d", freePort(t, false))}}
	ts := startServer(t, func(f *File) {
		f.Routing = &Routing{Outbounds: []Outbound{slow.as("w-slow"), quick.as("w-quick"), gone},
			Balancers: []Balancer{
				{Tag: "best", Selector: []string{"w-"}, Strategy: Strategy{Type: StrategyLeastPing}},
				{Tag: "dead", Selector: []string{"w-gone"}, FallbackTag: "w-slow"},
			},
			Rules:       []RoutingRule{{DomainSuffix: []string{"a.test"}, Outbound: "best"}, {DomainSuffix: []string{"b.test"}, Outbound: "dead", RuleTag: "the dead one"}},
			Observatory: &Observatory{SubjectSelector: []string{"w-"}, ProbeURL: page, ProbeInterval: "1s", EnableConcurrency: true}}
	})
	var v ObservatoryView
	waitFor(t, "all were tried", func() bool {
		v = ObservatoryView{}
		if _, err := ts.call("GET", "/api/routing/observatory", nil, &v); err != nil {
			t.Fatal(err)
		}
		for _, o := range v.Outbounds {
			if !o.Tried {
				return false
			}
		}
		return len(v.Outbounds) == 3
	})
	text, _ := json.Marshal(v)
	if v.Kind != "observatory" || !v.Outbounds[0].Alive || !v.Outbounds[1].Alive || v.Outbounds[2].Alive || v.Outbounds[2].Error == "" ||
		v.Outbounds[0].DelayMS < 80 || v.Outbounds[1].DelayMS >= v.Outbounds[0].DelayMS || v.Outbounds[0].Pings != nil {
		t.Errorf("the outbounds: %s", text)
	}
	if len(v.Balancers) != 2 || strings.Join(v.Balancers[0].Now, " ") != "w-quick" || len(v.Balancers[0].Outbounds) != 3 || v.Balancers[0].Fallback != "" ||
		len(v.Balancers[1].Now) != 0 || v.Balancers[1].Fallback != "w-slow" {
		t.Errorf("the balancers: %s", text)
	}
	var res RouteResult
	if _, err := ts.call("POST", "/api/routing/test", RouteTest{Destination: "www.a.test"}, &res); err != nil || res.Outbound != "w-quick" || res.Balancer != "best" || res.Rule != 2 { // the first is about torrents
		t.Errorf("where a site goes: %+v, %v", res, err)
	}
	if _, err := ts.call("POST", "/api/routing/test", RouteTest{Destination: "b.test"}, &res); err != nil || res.Outbound != "w-slow" || res.Balancer != "dead" || res.RuleTag != "the dead one" {
		t.Errorf("where another goes: %+v, %v", res, err)
	}
	// A change of something else leaves it as it is.
	before := quick.asked.Load()
	if _, err := ts.call("POST", "/api/users", NewUserRequest{Name: "bob"}, nil); err != nil {
		t.Fatal(err)
	}
	if v := ts.Observatory(); !v.Outbounds[0].Tried || quick.asked.Load() > before+1 {
		t.Errorf("after a user was added: %+v", v.Outbounds)
	}
}
