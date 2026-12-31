// SPDX-License-Identifier: AGPL-3.0-or-later

package discover

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/warp"
	"github.com/iprodev/novracore/internal/warp/places"
)

// ErrNotWARP is what WARPOf says of a chain that does not reach WARP straight
// over the network. Through another exit an endpoint is reached from the far end,
// and nothing can be found from here.
var ErrNotWARP = errors.New("discover: the chain does not reach WARP straight from here")

// WARP is what a search needs to know of a chain that reaches WARP straight over
// the network: over which of its tunnels, how the chain says it is reached, and
// what tells one of WARP's endpoints from another machine.
type WARP struct {
	Kind places.Kind
	Way  Way
	// Own is that the chain says itself how the flow begins, as a link made by
	// hand may: that is tried first.
	Own bool

	pins   []masque.Pin // over MASQUE
	prober warp.Prober  // over WireGuard
	device *warpDevice
}

// Way is how one of WARP's endpoints is reached: where, and how the flow there
// begins.
type Way struct {
	Endpoint netip.AddrPort
	Hello
	// RTT is how soon it answered, when it was asked.
	RTT time.Duration
}

// Hello is how a flow to an endpoint begins, to whoever looks at it.
type Hello struct {
	// Name is the server name asked for over MASQUE: "" for the one WARP's own
	// client asks for, NoName for none.
	Name string
	// Fragment is how the ClientHello is cut over HTTP/2: nil for not at all.
	Fragment *tlsfrag.Fragment
	// Noise is what goes ahead over HTTP/3 and WireGuard.
	Noise warp.Noise
	// Form is how WireGuard's messages go (warp.FormPlain, warp.FormTagged).
	Form string
}

// NoName is the Hello.Name of a handshake without one.
const NoName = "-"

// Same reports whether two flows begin alike.
func (h Hello) Same(o Hello) bool { return h.String() == o.String() }

// String says h in a few words, for a log, each its own.
func (h Hello) String() string {
	var out []string
	if h.Form == warp.FormTagged {
		out = append(out, "in WireGuard's newer form")
	}
	switch h.Name {
	case "":
	case NoName:
		out = append(out, "no name")
	default:
		out = append(out, "the name "+h.Name)
	}
	switch f := h.Fragment; {
	case f == nil:
	case f.NameOnly:
		out = append(out, "in tiny pieces")
	default:
		out = append(out, fmt.Sprintf("in pieces of %d to %d bytes", f.MinSize, f.MaxSize))
	}
	if !h.Noise.None() {
		out = append(out, "after "+h.Noise.String())
	}
	if len(out) == 0 {
		return "as WARP's own client"
	}
	return strings.Join(out, ", ")
}

type warpDevice struct {
	ID    string `json:"id"`
	Token string `json:"token"`
	API   string `json:"api"`
}

// warpOptions are those of WARP's exits a search reads.
type warpOptions struct {
	PrivateKey    string          `json:"private_key"`
	PeerPublicKey string          `json:"peer_public_key"`
	Endpoint      string          `json:"endpoint"`
	Reserved      []int           `json:"reserved"`
	Form          string          `json:"form"`
	Device        *warpDevice     `json:"device"`
	Pins          []string        `json:"pins"`
	SNI           string          `json:"sni"`
	NoSNI         bool            `json:"no_sni"`
	Fragment      json.RawMessage `json:"fragment"`
	Noise         json.RawMessage `json:"noise"`
}

// tunnels are WARP's, by their exits' names.
var tunnels = map[string]places.Kind{
	exit.WarpMASQUEName: places.HTTP3, exit.WarpMASQUEH2Name: places.HTTP2, exit.WarpWGName: places.WireGuard,
}

// WARPOf returns the WARP of a chain whose exit is one of WARP's, on the direct
// carrier with no exit between, and whose endpoint is an address; otherwise
// ErrNotWARP.
func WARPOf(c config.Chain) (WARP, error) {
	kind, ok := tunnels[c.Exit.Type]
	if !ok || c.Carrier.Type != carrier.DirectName || len(c.Via) > 0 || c.Session != nil || c.Wire != nil {
		return WARP{}, ErrNotWARP
	}
	var o warpOptions
	if err := json.Unmarshal(orEmpty(c.Exit.Options), &o); err != nil {
		return WARP{}, fmt.Errorf("discover: the exit: %w", err)
	}
	w := WARP{Kind: kind, device: o.Device, Own: o.SNI != "" || o.NoSNI || len(o.Fragment) > 0 || len(o.Noise) > 0 || o.Form != ""}
	var err error
	if w.Way, err = w.way(o, c.Exit.Options); err != nil {
		return WARP{}, err
	}
	if kind != places.WireGuard {
		if w.pins, err = exit.MASQUEPins(o.Pins); err != nil {
			return WARP{}, fmt.Errorf("discover: the exit's pins: %w", err)
		}
		return w, nil
	}
	if w.prober.PrivateKey, err = base64.StdEncoding.DecodeString(o.PrivateKey); err != nil {
		return WARP{}, fmt.Errorf("discover: the exit's private key: %w", err)
	}
	if w.prober.PeerPublicKey, err = base64.StdEncoding.DecodeString(o.PeerPublicKey); err != nil {
		return WARP{}, fmt.Errorf("discover: the exit's peer key: %w", err)
	}
	for i := 0; i < len(o.Reserved) && i < 3; i++ {
		w.prober.Reserved[i] = byte(o.Reserved[i])
	}
	w.prober.Pace = new(warp.Pace)
	return w, nil
}

// way reads the way options say.
func (w WARP) way(o warpOptions, raw json.RawMessage) (Way, error) {
	endpoint, err := netip.ParseAddrPort(o.Endpoint)
	if err != nil {
		return Way{}, ErrNotWARP
	}
	way := Way{Endpoint: endpoint}
	if w.Kind != places.WireGuard {
		way.Name = o.SNI
		if o.NoSNI {
			way.Name = NoName
		}
	} else if way.Form = o.Form; !warp.ValidForm(o.Form) {
		return Way{}, fmt.Errorf("discover: no form of WireGuard is called %q", o.Form)
	}
	if w.Kind == places.HTTP2 {
		way.Fragment, err = exit.MASQUEFragment(o.Fragment)
	} else {
		way.Noise, err = exit.NoiseOf(raw)
	}
	if err != nil {
		return Way{}, fmt.Errorf("discover: how the flow to WARP begins: %w", err)
	}
	return way, nil
}

// Write writes a way as a memory keeps it: the options of the exit it sets.
func (w WARP) Write(way Way) json.RawMessage {
	o := map[string]any{"endpoint": way.Endpoint.String()}
	if w.Kind != places.WireGuard {
		o["sni"], o["no_sni"] = way.Name, way.Name == NoName
		if way.Name == NoName {
			o["sni"] = ""
		}
	} else {
		o["form"] = way.Form
	}
	if w.Kind == places.HTTP2 {
		o["fragment"] = false
		if f := way.Fragment; f != nil {
			o["fragment"] = map[string]any{
				"size":      []int{f.MinSize, f.MaxSize},
				"delay_ms":  []int{int(f.MinDelay / time.Millisecond), int(f.MaxDelay / time.Millisecond)},
				"name_only": f.NameOnly,
			}
		}
	} else {
		n := map[string]any{"count": way.Noise.Count}
		if way.Noise.First != "" {
			n["first"] = way.Noise.First
		}
		if way.Noise.Count > 0 {
			n["size"] = []int{way.Noise.MinSize, way.Noise.MaxSize}
			n["delay_ms"] = []int{int(way.Noise.MinDelay / time.Millisecond), int(way.Noise.MaxDelay / time.Millisecond)}
		}
		o["noise"] = n
	}
	raw, _ := json.Marshal(o)
	return raw
}

// Read reads a way Write wrote.
func (w WARP) Read(raw json.RawMessage) (Way, error) {
	var o warpOptions
	if err := json.Unmarshal(raw, &o); err != nil {
		return Way{}, err
	}
	return w.way(o, raw)
}

// With returns c, whose WARP w is, reached over way.
func (w WARP) With(c config.Chain, way Way) (config.Chain, error) {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(orEmpty(c.Exit.Options), &fields); err != nil {
		return c, err
	}
	set := map[string]json.RawMessage{}
	if err := json.Unmarshal(w.Write(way), &set); err != nil {
		return c, err
	}
	for k, v := range set {
		fields[k] = v
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return c, err
	}
	c.Exit = config.Stage{Type: c.Exit.Type, Options: raw}
	return c, nil
}

// WithoutDevice returns c without the name of its device: its exit then does not ask
// the API itself to bring the device to its tunnel (ToWireGuard).
func WithoutDevice(c config.Chain) config.Chain {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(orEmpty(c.Exit.Options), &fields); err != nil {
		return c
	}
	delete(fields, "device")
	if raw, err := json.Marshal(fields); err == nil {
		c.Exit = config.Stage{Type: c.Exit.Type, Options: raw}
	}
	return c
}

// Hellos returns how the flow may begin, in the order it is tried in: as the chain
// says itself, if it does; over HTTP/2 showing each of names, then the name WARP's
// own client asks for, then none, whole, and then that one in pieces; over HTTP/3
// and WireGuard as a call does, and then after what else may go ahead of it. Over
// WireGuard all that is in its newer form, but its own form comes second, as a call
// begins: where the network stops the newer, or the endpoint does not know it.
func (w WARP) Hellos(names []string) []Hello {
	var out []Hello
	add := func(h Hello) {
		if !slices.ContainsFunc(out, h.Same) {
			out = append(out, h)
		}
	}
	if w.Own {
		add(w.Way.Hello)
	}
	quic, dns := warp.RandomNoise, warp.RandomNoise
	quic.First, dns.First = warp.NoiseQUIC, warp.NoiseDNS
	switch w.Kind {
	case places.HTTP2:
		for _, n := range names {
			add(Hello{Name: n})
		}
		pieces, tiny := tlsfrag.Default, tlsfrag.Tiny
		for _, h := range []Hello{{}, {Name: NoName}, {Fragment: &pieces}, {Fragment: &tiny}} {
			add(h)
		}
	case places.HTTP3:
		for _, n := range []warp.Noise{warp.CallNoise, {}, dns, warp.RandomNoise} {
			add(Hello{Noise: n})
		}
		add(Hello{Name: NoName, Noise: warp.CallNoise})
		add(Hello{Name: NoName})
	default:
		for i, n := range []warp.Noise{warp.CallNoise, quic, dns, warp.RandomNoise, {}} {
			add(Hello{Noise: n, Form: warp.FormTagged})
			if i == 0 {
				add(Hello{Noise: n})
			}
		}
	}
	return out
}

// others is how many connections are made to an endpoint over HTTP/2 that presents
// a key not known: there are machines that are no endpoint at the same address.
const others = 4

// Probe asks whether an endpoint of WARP's answers over way, within timeout, and
// returns how soon it did: over MASQUE, whether it presents one of the keys theirs
// do, for which no device is needed; over WireGuard, whether it takes the device's
// handshake. No tunnel is made, and none is said to carry anything.
func (w WARP) Probe(ctx context.Context, way Way, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	name, noName := way.Name, way.Name == NoName
	if noName {
		name = ""
	}
	switch w.Kind {
	case places.HTTP2:
		for tried := 1; ; tried++ {
			conn, err := sockmark.Dialer().DialContext(ctx, "tcp", way.Endpoint.String())
			if err != nil {
				return 0, err
			}
			if way.Fragment != nil {
				conn.(*net.TCPConn).SetNoDelay(true)
				conn = tlsfrag.Client(conn, *way.Fragment)
			}
			rtt, err := masque.ProbeH2(ctx, conn, masque.Config{ServerName: name, NoServerName: noName, Pins: w.pins})
			if !errors.Is(err, masque.ErrUntrusted) || tried == others {
				return rtt, err
			}
		}
	case places.HTTP3:
		p := &masque.Prober{ServerName: name, NoServerName: noName, Pins: w.pins}
		if !way.Noise.None() {
			p.Before = way.Noise.Send
		}
		return p.Probe(ctx, way.Endpoint)
	}
	p := w.prober
	p.Noise, p.Form = way.Noise, way.Form
	return p.Probe(ctx, way.Endpoint)
}

// Settle is how long a search goes on after the first answer, for a
// faster one: the first to answer is the first asked of those that
// answer, not the nearest.
var Settle = 1500 * time.Millisecond

// Search asks ways, one after another, warp.ProbeInterval apart, each given timeout
// to be answered, until ctx ends or Settle after the first answer, and returns those
// that answered, as they are in ways. Of those over MASQUE behind which there is a
// key not known they are returned only where there is no other: the exit asks the
// API whether it is one of WARP's.
func (w WARP) Search(ctx context.Context, ways []Way, timeout time.Duration) []Way {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	const (
		known    = 1
		notKnown = 2
	)
	var (
		mu       sync.Mutex
		answered = make([]int, len(ways))
		settle   sync.Once
		wg       sync.WaitGroup
	)
	ways = slices.Clone(ways)
	tick := time.NewTicker(warp.ProbeInterval)
	defer tick.Stop()
start:
	for i := range ways {
		if i > 0 {
			select {
			case <-tick.C:
			case <-ctx.Done():
				break start
			}
		}
		wg.Go(func() {
			rtt, err := w.Probe(ctx, ways[i], timeout)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ways[i].RTT, answered[i] = rtt, known
				settle.Do(func() { time.AfterFunc(Settle, cancel) })
			case errors.Is(err, masque.ErrUntrusted):
				answered[i] = notKnown
			}
		})
	}
	wg.Wait()
	for _, what := range []int{known, notKnown} {
		var out []Way
		for i, a := range answered {
			if a == what {
				out = append(out, ways[i])
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// Measured is what Measure found: how long the way in use took to answer, and
// the fastest of the others that did.
type Measured struct {
	// Own is the way in use, with the time it took; zero if it did not
	// answer.
	Own Way
	// Fastest is the fastest other way that answered, if Found.
	Fastest Way
	Found   bool
	// Tried and Answered count the other ways.
	Tried, Answered int
}

// measureTries is how often a way is asked when it counts: one handshake
// may be slow, or quick, by chance.
const measureTries = 3

// Measure finds out how long own, the way in use, takes to answer, the best of a few
// tries, and the same of the fastest of ways. Those are asked once each,
// warp.ProbeInterval apart, and the few that answered first again. Unlike a search,
// it waits for every answer, as the way in use answers first.
func (w WARP) Measure(ctx context.Context, own Way, ways []Way, timeout time.Duration) Measured {
	best := func(way Way) (Way, bool) {
		ok := false
		for range measureTries {
			rtt, err := w.Probe(ctx, way, timeout)
			if err == nil && (!ok || rtt < way.RTT) {
				way.RTT, ok = rtt, true
			}
			if ctx.Err() != nil {
				break
			}
		}
		return way, ok
	}
	out := Measured{Own: own, Tried: len(ways)}
	out.Own.RTT = 0
	if own, ok := best(own); ok {
		out.Own = own
	}

	var (
		mu       sync.Mutex
		answered []Way
		wg       sync.WaitGroup
	)
	tick := time.NewTicker(warp.ProbeInterval)
	defer tick.Stop()
ask:
	for i, way := range ways {
		if i > 0 {
			select {
			case <-tick.C:
			case <-ctx.Done():
				break ask
			}
		}
		wg.Go(func() {
			rtt, err := w.Probe(ctx, way, timeout)
			if err != nil {
				return
			}
			way.RTT = rtt
			mu.Lock()
			answered = append(answered, way)
			mu.Unlock()
		})
	}
	wg.Wait()
	out.Answered = len(answered)
	slices.SortFunc(answered, func(a, b Way) int { return cmp.Compare(a.RTT, b.RTT) })
	for _, way := range answered[:min(measureTries, len(answered))] {
		if again, ok := best(way); ok && (!out.Found || again.RTT < out.Fastest.RTT) {
			out.Fastest, out.Found = again, true
		}
	}
	return out
}

// ToWireGuard brings the device back to WireGuard if the API, asked as api says, says
// it is on MASQUE: no endpoint answers a device whose WireGuard key Cloudflare no
// longer has. It reports whether the device was moved. A link that does not name its
// device moves nothing.
func (w WARP) ToWireGuard(ctx context.Context, api warp.Client) (bool, error) {
	d := w.device
	if d == nil || d.ID == "" || d.Token == "" || !exit.PlausibleAPI(d.API) {
		return false, nil
	}
	api.BaseURL = d.API
	onMASQUE, err := api.OnMASQUE(ctx, d.ID, d.Token)
	if err != nil || !onMASQUE {
		return false, err
	}
	public, err := (&warp.Device{PrivateKey: w.prober.PrivateKey}).PublicKey()
	if err != nil {
		return false, err
	}
	return true, api.EnrollWireGuard(ctx, d.ID, d.Token, public)
}

// ErrNotTheDevice is what BackToMASQUE says of a chain that is not over
// MASQUE with the same device.
var ErrNotTheDevice = errors.New("discover: the chain is not over MASQUE with the same device")

// BackToMASQUE puts the device back on the MASQUE key of chain c, which is
// to be over MASQUE with the same device; it reports whether it did. It is
// for a device that ToWireGuard moved for a search that found nothing.
func (w WARP) BackToMASQUE(ctx context.Context, api warp.Client, c config.Chain) (bool, error) {
	d := w.device
	if d == nil || d.ID == "" || d.Token == "" || !exit.PlausibleAPI(d.API) {
		return false, nil
	}
	var o warpOptions
	if k := tunnels[c.Exit.Type]; k != places.HTTP3 && k != places.HTTP2 ||
		json.Unmarshal(orEmpty(c.Exit.Options), &o) != nil || o.Device == nil || o.Device.ID != d.ID {
		return false, ErrNotTheDevice
	}
	der, err := base64.StdEncoding.DecodeString(o.PrivateKey)
	if err != nil {
		return false, fmt.Errorf("discover: the MASQUE key: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return false, fmt.Errorf("discover: the MASQUE key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return false, errors.New("discover: the MASQUE key is not an ECDSA key")
	}
	api.BaseURL = d.API
	if _, err := api.EnrollMASQUE(ctx, d.ID, d.Token, key); err != nil {
		return false, err
	}
	return true, nil
}

// overMASQUE returns c with set done to the options of each of its exits to WARP
// over one of kinds.
func overMASQUE(c config.Chain, kinds []places.Kind, set func(o map[string]any) bool) config.Chain {
	do := func(s config.Stage) config.Stage {
		if k, ok := tunnels[s.Type]; !ok || !slices.Contains(kinds, k) {
			return s
		}
		var o map[string]any
		if err := json.Unmarshal(orEmpty(s.Options), &o); err != nil || o == nil || !set(o) {
			return s
		}
		if raw, err := json.Marshal(o); err == nil {
			s.Options = raw
		}
		return s
	}
	c.Exit = do(c.Exit)
	if len(c.Via) > 0 {
		via := make([]config.Stage, len(c.Via))
		for i, s := range c.Via {
			via[i] = do(s)
		}
		c.Via = via
	}
	return c
}

// WithMASQUEConnections returns c with its exits of WARP over MASQUE over
// HTTP/2 spreading their packets over n connections, where they do not say
// how many for themselves; c as it is for n of 1 or less.
func WithMASQUEConnections(c config.Chain, n int) config.Chain {
	if n <= 1 {
		return c
	}
	return overMASQUE(c, []places.Kind{places.HTTP2}, func(o map[string]any) bool {
		if _, ok := o["connections"]; ok {
			return false
		}
		o["connections"] = n
		return true
	})
}

// WithMASQUEPins returns chain c with pins, keys in hex, added to those of
// its exits over MASQUE.
func WithMASQUEPins(c config.Chain, pins []string) config.Chain {
	if len(pins) == 0 {
		return c
	}
	return overMASQUE(c, []places.Kind{places.HTTP3, places.HTTP2}, func(o map[string]any) bool {
		have, _ := o["pins"].([]any)
		for _, p := range pins {
			if !slices.Contains(have, any(p)) {
				have = append(have, p)
			}
		}
		o["pins"] = have
		return true
	})
}
