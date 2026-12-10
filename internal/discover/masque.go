// SPDX-License-Identifier: AGPL-3.0-or-later

package discover

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/warp"
)

// ErrNoMASQUE is what MASQUEOf says of a chain that is not WARP over MASQUE
// straight over the network.
var ErrNoMASQUE = errors.New("discover: the chain is no WARP over MASQUE from here")

// MASQUE is what a search needs to know of a chain that reaches WARP over
// MASQUE straight over the network, over HTTP/3 or HTTP/2, and the way it
// reaches it now.
type MASQUE struct {
	// H2 is MASQUE over HTTP/2 (TCP); otherwise over HTTP/3 (QUIC).
	H2  bool
	Way MASQUEWay
	// The name asked for and the keys the endpoint may present.
	sni  string
	pins []masque.Pin
}

// MASQUEWay is how an endpoint is reached: where, whether a server name
// is sent, how the ClientHello is cut (HTTP/2) and what noise goes first
// (HTTP/3). RTT is how long the endpoint took to present its key.
type MASQUEWay struct {
	Endpoint netip.AddrPort
	NoSNI    bool
	Fragment *tlsfrag.Fragment
	Noise    warp.Noise
	RTT      time.Duration
}

// same reports whether two ways differ only in where they lead.
func (w MASQUEWay) same(o MASQUEWay) bool {
	if w.NoSNI != o.NoSNI || w.Noise != o.Noise || (w.Fragment == nil) != (o.Fragment == nil) {
		return false
	}
	return w.Fragment == nil || *w.Fragment == *o.Fragment
}

// MASQUEOf returns the MASQUE of a chain whose exit is warp-masque or
// warp-masque-h2 on the direct carrier with no exit between, and whose
// endpoint is an address; otherwise ErrNoMASQUE.
func MASQUEOf(c config.Chain) (MASQUE, error) {
	h2 := c.Exit.Type == exit.WarpMASQUEH2Name
	if (!h2 && c.Exit.Type != exit.WarpMASQUEName) || c.Carrier.Type != carrier.DirectName || len(c.Via) > 0 || c.Session != nil || c.Wire != nil {
		return MASQUE{}, ErrNoMASQUE
	}
	var o struct {
		Endpoint string          `json:"endpoint"`
		SNI      string          `json:"sni"`
		NoSNI    bool            `json:"no_sni"`
		Pins     []string        `json:"pins"`
		Fragment json.RawMessage `json:"fragment"`
	}
	if err := json.Unmarshal(orEmpty(c.Exit.Options), &o); err != nil {
		return MASQUE{}, fmt.Errorf("discover: the exit: %w", err)
	}
	endpoint, err := netip.ParseAddrPort(o.Endpoint)
	if err != nil {
		return MASQUE{}, ErrNoMASQUE
	}
	pins, err := exit.MASQUEPins(o.Pins)
	if err != nil {
		return MASQUE{}, fmt.Errorf("discover: the exit's pins: %w", err)
	}
	m := MASQUE{H2: h2, sni: o.SNI, pins: pins, Way: MASQUEWay{Endpoint: endpoint, NoSNI: o.NoSNI}}
	if h2 {
		if m.Way.Fragment, err = exit.MASQUEFragment(o.Fragment); err != nil {
			return MASQUE{}, fmt.Errorf("discover: the exit's fragment: %w", err)
		}
	} else if m.Way.Noise, err = exit.MASQUENoise(c.Exit.Options); err != nil {
		return MASQUE{}, fmt.Errorf("discover: the exit's noise: %w", err)
	}
	return m, nil
}

// probe reports how long the endpoint of a way took to present one of
// the pinned keys, or why it did not.
func (m MASQUE) probe(ctx context.Context, w MASQUEWay, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if m.H2 {
		conn, err := sockmark.Dialer().DialContext(ctx, "tcp", w.Endpoint.String())
		if err != nil {
			return 0, err
		}
		var c net.Conn = conn
		if w.Fragment != nil {
			conn.(*net.TCPConn).SetNoDelay(true)
			c = tlsfrag.Client(conn, *w.Fragment)
		}
		return masque.ProbeH2(ctx, c, masque.Config{ServerName: m.sni, NoServerName: w.NoSNI, Pins: m.pins})
	}
	p := &masque.Prober{ServerName: m.sni, NoServerName: w.NoSNI, Pins: m.pins}
	if w.Noise.Count > 0 || w.Noise.First != "" {
		noise := w.Noise
		p.Before = func(ctx context.Context, write func([]byte) error) error { return noise.Send(ctx, write) }
	}
	return p.Probe(ctx, w.Endpoint)
}

// Answers reports whether the endpoint presents a key as the chain
// reaches it now, within timeout: one of its pins, or one not known, which
// the chain's exit asks the API about (and takes only if the API names
// it). A search counts only an endpoint that presents a pin.
func (m MASQUE) Answers(ctx context.Context, timeout time.Duration) bool {
	_, err := m.probe(ctx, m.Way, timeout)
	return err == nil || errors.Is(err, masque.ErrUntrusted) && ctx.Err() == nil
}

// tinyPieces cuts a ClientHello into pieces of 1 to 4 bytes, 5 to 15 ms
// apart, as far as the end of the server name, and sends the rest whole:
// for a censor that puts larger pieces together again. All of a
// ClientHello in such pieces would take over ten seconds, longer than a
// probe waits.
var tinyPieces = tlsfrag.Fragment{MinSize: 1, MaxSize: 4, MinDelay: 5 * time.Millisecond, MaxDelay: 15 * time.Millisecond, NameOnly: true}

// ways returns the ways a search tries at each endpoint, the chain's own
// first: with and without a server name, and over HTTP/2 with the
// ClientHello in pieces, in tiny pieces, and whole; over HTTP/3 with no
// noise first, or a DNS question, a STUN request or random bytes first.
func (m MASQUE) ways() []MASQUEWay {
	var shapes []MASQUEWay
	for _, noSNI := range []bool{false, true} {
		if m.H2 {
			def, tiny := tlsfrag.Default, tinyPieces
			for _, f := range []*tlsfrag.Fragment{&def, &tiny, nil} {
				shapes = append(shapes, MASQUEWay{NoSNI: noSNI, Fragment: f})
			}
			continue
		}
		for _, n := range append([]warp.Noise{{}}, Noises()[1:4]...) {
			shapes = append(shapes, MASQUEWay{NoSNI: noSNI, Noise: n})
		}
	}
	out := []MASQUEWay{m.Way}
	for _, w := range shapes {
		if !w.same(m.Way) {
			out = append(out, w)
		}
	}
	return out
}

// FindMASQUE looks for a way to an endpoint that presents a pinned key:
// the chain's own endpoint in each of the other ways, then the candidates
// in the chain's way and then in each of the others. The probes are
// started in that order, warp.ProbeInterval apart, each given timeout;
// Settle after the first answer the search ends, with the way that
// answered the fastest. It reports false when none came before ctx ended.
func (m MASQUE) FindMASQUE(ctx context.Context, candidates []netip.AddrPort, timeout time.Duration) (MASQUEWay, bool) {
	ways := m.ways()
	var probes []MASQUEWay
	for _, w := range ways[1:] {
		w.Endpoint = m.Way.Endpoint
		probes = append(probes, w)
	}
	for _, w := range ways {
		for _, e := range candidates {
			if e == m.Way.Endpoint {
				continue
			}
			w.Endpoint = e
			probes = append(probes, w)
		}
	}

	return fastest(ctx, probes, func(ctx context.Context, w MASQUEWay) (MASQUEWay, bool) {
		rtt, err := m.probe(ctx, w, timeout)
		w.RTT = rtt
		return w, err == nil
	}, func(w MASQUEWay) time.Duration { return w.RTT })
}

// Measured is what Measure found: how long the chain's own way took to
// present a pinned key, and the fastest of the others that did.
type Measured struct {
	// Own is the chain's way, with the time it took; zero if it did not
	// answer.
	Own MASQUEWay
	// Fastest is the fastest other way that answered, if Found.
	Fastest MASQUEWay
	Found   bool
	// Tried and Answered count the other ways.
	Tried, Answered int
}

// measureTries is how often a way is asked when it counts: one handshake
// may be slow, or quick, by chance.
const measureTries = 3

// Measure finds out how long the chain's own way takes to present a pinned
// key, the best of a few tries, and the same of the fastest of the ways a
// search would try instead: its endpoint in the other ways, and the
// candidates in its own way, which is the one known to get through here.
// Those are asked once each, warp.ProbeInterval apart, and the few that
// answered first again. Unlike a search, it waits for every answer, as the
// way in use answers first.
func (m MASQUE) Measure(ctx context.Context, candidates []netip.AddrPort, timeout time.Duration) Measured {
	best := func(w MASQUEWay) (MASQUEWay, bool) {
		ok := false
		for range measureTries {
			rtt, err := m.probe(ctx, w, timeout)
			if err == nil && (!ok || rtt < w.RTT) {
				w.RTT, ok = rtt, true
			}
			if ctx.Err() != nil {
				break
			}
		}
		return w, ok
	}
	var out Measured
	out.Own = m.Way
	out.Own.RTT = 0
	if own, ok := best(m.Way); ok {
		out.Own = own
	}

	ways := m.ways()
	var probes []MASQUEWay
	for _, w := range ways[1:] {
		w.Endpoint = m.Way.Endpoint
		probes = append(probes, w)
	}
	for _, e := range candidates {
		if e == m.Way.Endpoint {
			continue
		}
		w := m.Way
		w.Endpoint, w.RTT = e, 0
		probes = append(probes, w)
	}
	out.Tried = len(probes)

	var (
		mu       sync.Mutex
		answered []MASQUEWay
		wg       sync.WaitGroup
	)
	tick := time.NewTicker(warp.ProbeInterval)
	defer tick.Stop()
ask:
	for i, w := range probes {
		if i > 0 {
			select {
			case <-tick.C:
			case <-ctx.Done():
				break ask
			}
		}
		wg.Add(1)
		go func(w MASQUEWay) {
			defer wg.Done()
			rtt, err := m.probe(ctx, w, timeout)
			if err != nil {
				return
			}
			w.RTT = rtt
			mu.Lock()
			answered = append(answered, w)
			mu.Unlock()
		}(w)
	}
	wg.Wait()
	out.Answered = len(answered)
	slices.SortFunc(answered, func(a, b MASQUEWay) int { return cmp.Compare(a.RTT, b.RTT) })
	for _, w := range answered[:min(measureTries, len(answered))] {
		if again, ok := best(w); ok && (!out.Found || again.RTT < out.Fastest.RTT) {
			out.Fastest, out.Found = again, true
		}
	}
	return out
}

// Settle is how long a search goes on after the first answer, for a
// faster one: the first to answer is the first asked of those that
// answer, not the nearest.
var Settle = 1500 * time.Millisecond

// fastest asks probes one after another, warp.ProbeInterval apart, each
// with probe, until ctx ends or Settle after the first answer, and returns
// the answer whose rtt is shortest; false when none answered.
func fastest[T any](ctx context.Context, probes []T, probe func(context.Context, T) (T, bool), rtt func(T) time.Duration) (T, bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu    sync.Mutex
		best  T
		found bool
		first = make(chan struct{})
		once  sync.Once
	)
	go func() {
		select {
		case <-first:
			select {
			case <-time.After(Settle):
			case <-ctx.Done():
			}
			cancel()
		case <-ctx.Done():
		}
	}()
	var wg sync.WaitGroup
	tick := time.NewTicker(warp.ProbeInterval)
	defer tick.Stop()
start:
	for i, p := range probes {
		if i > 0 {
			select {
			case <-tick.C:
			case <-ctx.Done():
				break start
			}
		}
		wg.Add(1)
		go func(p T) {
			defer wg.Done()
			got, ok := probe(ctx, p)
			if !ok {
				return
			}
			mu.Lock()
			if !found || rtt(got) < rtt(best) {
				best, found = got, true
			}
			mu.Unlock()
			once.Do(func() { close(first) })
		}(p)
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	return best, found
}

// Strings writes a way as a memory keeps it: the options it changes, as
// one JSON object.
func (w MASQUEWay) Strings(h2 bool) []string {
	o := map[string]any{"endpoint": w.Endpoint.String(), "no_sni": w.NoSNI}
	if h2 {
		o["fragment"] = false
		if w.Fragment != nil {
			o["fragment"] = map[string]any{
				"size":      []int{w.Fragment.MinSize, w.Fragment.MaxSize},
				"delay_ms":  []int{int(w.Fragment.MinDelay / time.Millisecond), int(w.Fragment.MaxDelay / time.Millisecond)},
				"name_only": w.Fragment.NameOnly,
			}
		}
	} else {
		o["noise"] = noiseOptions(w.Noise)
	}
	raw, _ := json.Marshal(o)
	return []string{string(raw)}
}

// Describe says a way in a few words, for the log.
func (w MASQUEWay) Describe(h2 bool) string {
	name := "with the server name"
	if w.NoSNI {
		name = "with no server name"
	}
	switch {
	case h2 && w.Fragment == nil:
		return name + ", the ClientHello whole"
	case h2 && w.Fragment.MaxSize <= tinyPieces.MaxSize:
		return name + ", the ClientHello in tiny pieces"
	case h2:
		return name + ", the ClientHello in pieces"
	case w.Noise.First != "":
		return name + ", after a " + w.Noise.First + " packet and random bytes"
	case w.Noise.Count > 0:
		return name + ", after random bytes"
	}
	return name
}

// WithMASQUE returns c with a way found, as Strings wrote it, in its exit's
// options.
func WithMASQUE(c config.Chain, found []string) (config.Chain, error) {
	if len(found) != 1 {
		return c, errors.New("discover: what was found for MASQUE is one set of options")
	}
	patch := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(found[0]), &patch); err != nil {
		return c, err
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(orEmpty(c.Exit.Options), &fields); err != nil {
		return c, err
	}
	for k, v := range patch {
		fields[k] = v
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return c, err
	}
	out := c
	out.Exit = config.Stage{Type: c.Exit.Type, Options: raw}
	if _, err := MASQUEOf(out); err != nil {
		return c, err
	}
	return out, nil
}

// WithMASQUEConnections returns c with its exits of WARP over MASQUE over
// HTTP/2 spreading their packets over n connections, where they do not say
// how many for themselves; c as it is for n of 1 or less.
func WithMASQUEConnections(c config.Chain, n int) config.Chain {
	if n <= 1 {
		return c
	}
	set := func(s config.Stage) config.Stage {
		if s.Type != exit.WarpMASQUEH2Name {
			return s
		}
		var o map[string]any
		if err := json.Unmarshal(orEmpty(s.Options), &o); err != nil || o == nil {
			return s
		}
		if _, ok := o["connections"]; ok {
			return s
		}
		o["connections"] = n
		if raw, err := json.Marshal(o); err == nil {
			s.Options = raw
		}
		return s
	}
	c.Exit = set(c.Exit)
	if len(c.Via) > 0 {
		via := make([]config.Stage, len(c.Via))
		for i, s := range c.Via {
			via[i] = set(s)
		}
		c.Via = via
	}
	return c
}

// WithMASQUEPins returns chain c with pins, keys in hex, added to those of
// its exits over MASQUE.
func WithMASQUEPins(c config.Chain, pins []string) config.Chain {
	if len(pins) == 0 {
		return c
	}
	add := func(s config.Stage) config.Stage {
		if s.Type != exit.WarpMASQUEName && s.Type != exit.WarpMASQUEH2Name {
			return s
		}
		var o map[string]any
		if err := json.Unmarshal(orEmpty(s.Options), &o); err != nil || o == nil {
			return s
		}
		have, _ := o["pins"].([]any)
		for _, p := range pins {
			if !slices.Contains(have, any(p)) {
				have = append(have, p)
			}
		}
		o["pins"] = have
		if raw, err := json.Marshal(o); err == nil {
			s.Options = raw
		}
		return s
	}
	c.Exit = add(c.Exit)
	if len(c.Via) > 0 {
		via := make([]config.Stage, len(c.Via))
		for i, s := range c.Via {
			via[i] = add(s)
		}
		c.Via = via
	}
	return c
}
