// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/awake"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/netstack"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
	"github.com/iprodev/novracore/internal/warp"
	"github.com/iprodev/novracore/internal/wire"
)

// A network that lets the handshake with an endpoint of WARP's through may stop
// what follows, after some packets or some seconds, without a word; and to it each
// of the device's ports is a connection of its own. So a tunnel over UDP, straight
// over the network, goes on from another port where the one it is on was stopped,
// and leaves each before, once it is known after how much that comes
// (udpway.Hopper). The endpoint knows the tunnel by its keys, not by where it comes
// from: what is open inside goes on.

// path is how such a tunnel reaches its endpoint.
type path struct {
	dialer   transport.PacketDialer
	endpoint transport.Address
	noise    warp.Noise
	// straight is that it is over the network itself: names looks the endpoint up,
	// limits is what was learned of its ports there, least how long each is used,
	// and meter is told of them.
	straight bool
	names    *names.Resolver
	limits   func() *udpway.Limits
	least    time.Duration
	meter    *wire.Meter

	// usedUp, if set, is called where a port was used up by what came over it.
	usedUp atomic.Pointer[func()]

	mu   sync.Mutex
	hop  *udpway.Hopper   // the one in use
	hops []*udpway.Hopper // the last dialled, it among them
	past int              // the ports of those before them
}

func newPath(ctx context.Context, env transport.Env, below transport.Stage, endpoint transport.Address, noise warp.Noise) *path {
	return &path{dialer: below.(transport.PacketDialer), endpoint: endpoint, noise: noise, straight: below.Name() == carrier.DirectName,
		names: env.Names, limits: env.PortLimits, meter: wire.Of(ctx)}
}

// dial opens the path, on which the flow begins as the noise has it.
func (p *path) dial(ctx context.Context) (net.PacketConn, error) {
	if !p.straight {
		link, err := p.dialer.DialPacket(ctx, p.endpoint)
		if err != nil {
			return nil, err
		}
		link, _ = p.noise.Over(link)
		return link, nil
	}
	c := udpway.HopperConfig{Begin: p.begin, Least: p.least, Meter: p.meter, UsedUp: func() {
		if f := p.usedUp.Load(); f != nil {
			(*f)()
		}
	}}
	if p.limits != nil {
		c.Limits = p.limits()
	}
	// Each port is one that was not used for a while: a network takes what comes from one that
	// it stopped for the same flow still, and some twenty a second come to be used.
	h, err := carrier.HopTo(sockmark.InTurn(ctx), p.names, p.endpoint, c)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hops = append(p.hops, h); len(p.hops) > 4 {
		p.past += p.hops[0].Ports()
		p.hops = slices.Delete(p.hops, 0, 1)
	}
	p.hop = h
	return systems{h}, nil
}

// systems is a socket whose buffers stay as the system makes them, though QUIC asks for larger
// ones: of what comes in one go it keeps 128 datagrams for whoever reads them, and a buffer that
// holds more has the rest lost there, where the far end, which the loss of a few would have
// slowed down, does not see it (a call beside a download over HTTP/3: 97 % of its words answered
// with larger ones, 99 % without).
type systems struct{ net.PacketConn }

// begin is what goes first on a port: what the first of them began with. A call's
// beginning goes on each, and once more after a silence. What goes ahead of a
// handshake alone (before) does so there; a port that goes on with a tunnel
// begins with it.
func (p *path) begin(port int, again bool) [][]byte {
	if p.noise.First != warp.NoiseSTUN && (port == 0 || again) {
		return nil
	}
	return p.noise.Packets()
}

// before is what of the noise goes ahead of each handshake.
func (p *path) before() warp.Noise {
	if p.noise.First == warp.NoiseSTUN {
		return warp.Noise{}
	}
	return p.noise
}

// hopper is what the tunnel goes over now; nil where it cannot go on from another
// port.
func (p *path) hopper() *udpway.Hopper {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hop
}

// back has the tunnel go over h again, what was dialled since having come to nothing.
func (p *path) back(h *udpway.Hopper) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hop = h
}

// ports is how many ports the tunnel went over.
func (p *path) ports() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.past
	for _, h := range p.hops {
		n += h.Ports()
	}
	return max(n, 1)
}

const (
	// silentFirst is how long nothing comes out of a tunnel, something having gone
	// into it, until a resolver is asked through it; silentAsked, how long after
	// that the port is left; and silentPort, how long each after it is waited for.
	// None is shorter than the line takes to answer twice.
	silentFirst = 750 * time.Millisecond
	silentAsked = 1250 * time.Millisecond
	silentPort  = 550 * time.Millisecond
	// portsSoon ports are tried so, one after another, and portsLate more for
	// portSlower times as long each: the network may be gone. Until portsDoubt of
	// them were silent too, the tunnel is not known to be stopped (Moving).
	portsSoon, portsLate, portSlower, portsDoubt = 6, 4, 4, 2
	// portLittle is how many packets a port lets through at the least for a tunnel that stays
	// on each for a while (path.least) to be of use where it is stopped sooner than that.
	portLittle = 64
	// usedFor is how long nothing goes into a tunnel in the midst of a download, over a port
	// that what came has used up, until a resolver is asked. That goes over the next: what was
	// lost beyond what the network let through comes again there, and not to the one that is
	// stopped. Servers send it again after 200 ms and more, each time twice as late.
	usedFor = 200 * time.Millisecond
	// tookLasts is how long a line is taken to be as slow as a resolver's answer
	// was.
	tookLasts = time.Minute
	// toldLoud is how often a tunnel says aloud that it went on.
	toldLoud = 5
)

// goesOn has a tunnel go on from another port when it went silent.
type goesOn struct {
	path *path
	net  *netstack.Stack
	ask  func() *asker
	// line is how long the endpoint takes to answer. greet, if set, begins the
	// tunnel anew on the port that it is on, as the endpoint may know it no more,
	// and greeted is when that was last answered.
	line    func() time.Duration
	greet   func()
	greeted func() time.Time
	// filling, if set, reports whether the tunnel is not known yet to carry.
	filling func() bool
	// anew, if set, opens another tunnel in the place of one from which nothing
	// comes, from whatever port, and reports whether it did.
	anew func(ctx context.Context) bool
	log  *slog.Logger

	poke   chan struct{}
	moving atomic.Bool
	lost   bool // nothing came from any port the last time; run's own

	mu      sync.Mutex
	took    time.Duration // what a resolver took to answer, at tookAt
	tookAt  time.Time
	stops   int
	longest time.Duration
}

func newGoesOn(p *path, stack *netstack.Stack, ask func() *asker, line func() time.Duration, log *slog.Logger) *goesOn {
	g := &goesOn{path: p, net: stack, ask: ask, line: line, log: log, poke: make(chan struct{}, 1)}
	usedUp := g.usedUp
	p.usedUp.Store(&usedUp)
	return g
}

// Moving implements transport.Mover.
func (g *goesOn) Moving() bool { return g.moving.Load() }

// usedUp is path.usedUp: nothing that comes may come over the port in use any more.
func (g *goesOn) usedUp() {
	h := g.path.hopper()
	if h == nil || !g.net.Midst() {
		return
	}
	ports := h.Ports()
	time.AfterFunc(usedFor, func() {
		if g.path.hopper() == h && h.Ports() == ports && g.net.Midst() {
			ask := g.ask()
			ask.ask(context.Background())
			g.learn(ask)
		}
	})
}

// run watches the tunnel, which is up, until ctx is done. It does nothing while
// nothing goes into the tunnel.
func (g *goesOn) run(ctx context.Context) {
	g.net.WhenWaiting(func() {
		select {
		case g.poke <- struct{}{}:
		default:
		}
	})
	for {
		for g.look(ctx) {
		}
		select {
		case <-g.poke:
		case <-ctx.Done():
			return
		}
	}
}

// look waits until nothing has come for silentFirst since something went, and then
// has the tunnel go on; false once something came.
func (g *goesOn) look(ctx context.Context) bool {
	since := g.since(time.Now())
	if since.IsZero() || ctx.Err() != nil {
		return false
	}
	if g.lost && g.greet != nil {
		g.greet() // the network may be back, and the endpoint know the tunnel no more
	}
	g.lost = false
	if left := g.least(silentFirst) - time.Since(since); left > 0 {
		pause(ctx, left)
		return true
	}
	g.goOn(ctx, since)
	return true
}

// since is since when the tunnel is silent, though something went into it: not since
// before the device slept. A zero time where it is not.
func (g *goesOn) since(now time.Time) time.Time {
	since := g.net.Waits()
	if woke, slept := awake.Since(now); slept > 0 && !since.IsZero() && since.Before(woke) {
		return woke
	}
	return since
}

// least is d, or twice as long as the line takes to answer, if that is longer.
func (g *goesOn) least(d time.Duration) time.Duration {
	took := g.line()
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Since(g.tookAt) < tookLasts {
		took = max(took, g.took)
	}
	return max(d, 2*took)
}

// goOn asks a resolver through the tunnel, silent since since, and where that is not
// answered goes on to one port after another until something comes; and after portsSoon of
// them has another tunnel made meanwhile, where the endpoint may not follow.
func (g *goesOn) goOn(ctx context.Context, since time.Time) {
	ask := g.ask()
	defer g.learn(ask)
	ask.ask(ctx)
	if g.comes(ctx, since, g.least(silentAsked)) {
		return
	}
	h := g.path.hopper()
	if h == nil || ctx.Err() != nil {
		g.net.WaitAnew()
		return
	}
	if g.little(h) {
		return
	}
	defer g.moving.Store(false)
	for tried := 1; tried <= portsSoon+portsLate; tried++ {
		if ctx.Err() != nil {
			return
		}
		each := g.least(silentPort)
		if tried > portsSoon {
			each *= portSlower
		}
		if tried == portsSoon+1 && g.anew != nil {
			until, stop := context.WithCancel(ctx)
			defer stop()
			go func() {
				if g.anew(until) {
					ask.ask(ctx)
				}
			}()
		}
		g.moving.Store(tried <= portsDoubt)
		h.Stopped()
		ask.ask(ctx)
		if g.greet == nil {
			if g.comes(ctx, since, each) {
				g.wentOn(tried, since)
				return
			}
			continue
		}
		// What goes as it went before comes first, on the first port alone.
		if tried == 1 && g.comes(ctx, since, each/2) || g.greets(ctx, since, each, ask) {
			g.wentOn(tried, since)
			return
		}
	}
	if ctx.Err() != nil {
		return
	}
	g.log.Info("nothing comes out of the tunnel any more, from whatever port of the device's", "tried", portsSoon+portsLate, "silent for", seconds(time.Since(since)))
	g.lost = true
	g.net.WaitAnew() // until something goes into it again
}

// little reports whether the port that the tunnel is on was stopped after so few packets that
// it is of no use to go on from another: the tunnel is to stay on each for longer than that one
// lasted, and is being filled. Silent as it is, it is not taken then, and others are tried.
func (g *goesOn) little(h *udpway.Hopper) bool {
	packets, lived := h.Passed()
	return g.filling != nil && lived < g.path.least && packets < portLittle && g.filling()
}

// greets has the tunnel begin anew on the port that it is on, and reports whether
// something comes out of it, the greeting being answered within each.
func (g *goesOn) greets(ctx context.Context, since time.Time, each time.Duration, ask *asker) bool {
	begun := time.Now()
	g.greet()
	for end := begun.Add(each); time.Now().Before(end) && ctx.Err() == nil; {
		if g.comes(ctx, since, 10*time.Millisecond) {
			return true
		}
		if g.greeted().After(begun) {
			ask.ask(ctx)
			return g.comes(ctx, since, each)
		}
	}
	return false
}

// comes waits up to d for something to come out of the tunnel, silent since since,
// and reports whether it did, or the device slept meanwhile, which begins it all
// anew.
func (g *goesOn) comes(ctx context.Context, since time.Time, d time.Duration) bool {
	for end := time.Now().Add(d); ; {
		if now := g.since(time.Now()); now.IsZero() || now.After(since) {
			return true
		}
		left := time.Until(end)
		if left <= 0 || ctx.Err() != nil {
			return false
		}
		pause(ctx, min(left, 10*time.Millisecond))
	}
}

// learn takes from ask how long the resolver took, once an answer that is late has
// had its time.
func (g *goesOn) learn(ask *asker) {
	time.AfterFunc(5*time.Second, func() {
		ask.mu.Lock()
		took := ask.took
		ask.mu.Unlock()
		ask.close()
		if took > 0 {
			g.mu.Lock()
			g.took, g.tookAt = took, time.Now()
			g.mu.Unlock()
		}
	})
}

// wentOn notes that the tunnel goes on after so many ports tried, unless it was the
// device that slept.
func (g *goesOn) wentOn(tried int, since time.Time) {
	if woke, slept := awake.Since(time.Now()); slept > 0 && since.Before(woke) {
		return
	}
	silent := time.Since(since)
	g.mu.Lock()
	g.stops++
	g.longest = max(g.longest, silent)
	level := slog.LevelInfo
	if g.stops > toldLoud {
		level = slog.LevelDebug
	}
	g.mu.Unlock()
	g.log.Log(context.Background(), level, "the tunnel went silent, and goes on from another port of the device's", "tried", tried, "silent for", seconds(silent), "ports so far", g.path.ports())
}

// told is what a log says of a tunnel that is over: over how many ports it went, how
// often it went silent until it went on from another, and for how long at the most.
func (g *goesOn) told() []any {
	g.mu.Lock()
	defer g.mu.Unlock()
	return []any{"ports", g.path.ports(), "silent times", g.stops, "longest silence", seconds(g.longest)}
}

func seconds(d time.Duration) string { return d.Round(10 * time.Millisecond).String() }

func pause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}
