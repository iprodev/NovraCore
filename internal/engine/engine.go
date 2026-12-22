// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/httpproxy"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/redact"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
)

const (
	// buildTimeout bounds connecting one chain, and probeTimeout opening
	// one stream through it to see that it carries traffic.
	buildTimeout = 60 * time.Second
	probeTimeout = 15 * time.Second

	// When every chain has failed, the next round waits: retryFirst at
	// first, twice as long each time, retryMax at most.
	retryFirst = 2 * time.Second
	retryMax   = time.Minute

	// A check that fails is made once more after recheckAfter before the
	// path counts as lost: one lost packet is not a lost path.
	recheckAfter = 3 * time.Second

	// Where the check fails while a way of the session was heard within
	// answeredWithin, the connection is kept, another way made beside it,
	// and the check made again every checkAgain; it is given up only once
	// no way answers, or the check has failed for stuckFor (the server
	// itself may not reach the internet then).
	answeredWithin = 25 * time.Second
	checkAgain     = 15 * time.Second
	stuckFor       = 2 * time.Minute

	// A chain lost within shortLived of connecting is tried after the
	// others for lastFor: a tunnel a censor lets come up and then stops,
	// as WireGuard where it is filtered, would otherwise be tried first
	// every time, and be lost again every time.
	shortLived = 5 * time.Minute
	lastFor    = 30 * time.Minute

	// A server that keeps accounts is asked for the user's every
	// accountEvery while connected, each time for at most accountTimeout.
	accountEvery   = time.Minute
	accountTimeout = 30 * time.Second
)

// Memory is where the engine keeps which chain of a profile connected on
// which network. The store implements it.
type Memory interface {
	// Recall returns the digest of the chain to try first, or "".
	Recall(profile, network string) string
	// Remember notes the chain that connected.
	Remember(profile, network, chain string) error
}

// Config is what an engine is made of.
type Config struct {
	// Registry holds the stages chains are built from.
	Registry *transport.Registry
	// Logger receives the engine's log, and that of the stages it
	// builds. Subscribers receive it as well.
	Logger *slog.Logger
	// Memory, if set, is asked which chain to try first, and told which
	// connected.
	Memory Memory
	// Network, if set, names the network the device is on, for Memory.
	Network func() string
	// OpenTUN opens the system's tunnel device for a session whose
	// settings ask for one. Nil, such a session fails with ErrNoTUN.
	OpenTUN func(TUNOptions) (TUNDevice, error)
	// SystemProxy, if set, points the system's proxy settings at the
	// session's proxies while a session whose settings ask for it
	// (system_proxy) is up, and returns how to put them back. Nil, such
	// a session fails with ErrNoSystemProxy.
	SystemProxy func(ProxyAddrs) (restore func(), err error)
	// Mark is the mark the engine's own sockets carry while a tunnel
	// device is up, so that the routing into the device can leave them
	// alone; zero where the device needs none.
	Mark uint32
	// Resolvers, if set, returns the resolvers of the network the device
	// is on, as host:port, for the names the routing rules send directly.
	// Nil means what the system's files say.
	Resolvers func() []string
	// GeoDir, if set, is where lists for the routing rules are kept: the
	// geosite.dat and geoip.dat that take the place of those that come
	// with Novra, and the files rules name with ext:.
	GeoDir string
	// Web, if set, returns the device's own browser stack while the app
	// has one (transport.Env.Web), nil while not; the ways.browser
	// setting can leave it unused.
	Web func() func(address string, http3 bool) http.RoundTripper
	// RTC, if set, returns the device's own WebRTC while the app has one
	// (transport.Env.RTC), nil while not; the ways.browser setting can
	// leave it unused too.
	RTC func() func(ctx context.Context, answer, servers string) (net.Conn, error)
}

// web is the browser stack the chains are given, while the settings
// last given let it be used (ApplyBrowser).
func (e *Engine) web() func(address string, http3 bool) http.RoundTripper {
	if e.cfg.Web == nil || e.browserOff.Load() {
		return nil
	}
	return e.cfg.Web()
}

// rtc is the device's WebRTC the chains are given, while the settings
// last given let the browser be used (ApplyBrowser).
func (e *Engine) rtc() func(ctx context.Context, answer, servers string) (net.Conn, error) {
	if e.cfg.RTC == nil || e.browserOff.Load() {
		return nil
	}
	return e.cfg.RTC()
}

// ApplyBrowser takes whether the ways may use the device's browser stack
// (ways.browser): for the chains built from now on.
func (e *Engine) ApplyBrowser(w config.WaysSettings) {
	e.browserOff.Store(w.Browser == config.BrowserOff)
}

// ApplyCDN takes the user's own addresses of the CDN, which ways through
// a CDN try first from now on.
func (e *Engine) ApplyCDN(c config.CDNSettings) {
	list := slices.Clone(c.Addresses)
	e.cdnAddrs.Store(&list)
}

// cdnAddresses are the user's own addresses of the CDN (ApplyCDN).
func (e *Engine) cdnAddresses() []string {
	if p := e.cdnAddrs.Load(); p != nil {
		return *p
	}
	return nil
}

// ConnectOptions say how a connection is made.
type ConnectOptions struct {
	// KeepTrying has the chains tried again, round after round, until
	// one connects. Without it one round is made, and the engine fails
	// with the reasons if no chain connects in it.
	KeepTrying bool
	// Others are the profiles the routing rules send destinations
	// through, other than the one that connects, by their IDs (Others
	// gathers them). Their chains are built when something is first sent
	// through them.
	Others map[string]config.Profile
	// First is the digest of the chain tried first in the first round,
	// in the place of the one remembered: a way a ping found soonest.
	First string
}

// Status is the engine's state and what goes with it.
type Status struct {
	State State `json:"-"`
	// StateName is State as the control API names it.
	StateName string `json:"state"`
	// Since is when the state was entered.
	Since time.Time `json:"since"`
	// Profile and Name are the profile that is connected, being
	// connected, or failed to connect.
	Profile string `json:"profile,omitempty"`
	Name    string `json:"name,omitempty"`
	// Chain lists the stages of the active chain, from the top down.
	Chain string `json:"chain,omitempty"`
	// Extra lists the other chains that carry the session beside Chain
	// (several ways at once), each as Chain does.
	Extra []string `json:"extra,omitempty"`
	// Trying lists the chains being tried while the engine connects or
	// reconnects, each as Chain does, in the profile's order: chains
	// that do not get in each other's way are tried side by side.
	Trying []string `json:"trying,omitempty"`
	// Error is why the engine failed, or why it is reconnecting.
	Error string `json:"error,omitempty"`
	// Steadiness says whether the ways hold on this network: "moved",
	// the ways to an address of the server were lost seconds after they
	// were made, and others carry the session; "unsteady", they were and
	// no other way carries it. "" while nothing is known amiss.
	Steadiness string `json:"steadiness,omitempty"`
	// Guarded: ways keep being lost on this network lately, so no new way
	// is kept ready beside the one in use, and it is not changed for a
	// faster one, until the network has been calm for ten minutes.
	Guarded bool `json:"guarded,omitempty"`
	// Refusal, when the engine failed because the server turned the
	// user away on every way, says why: "expired", "used_up",
	// "disabled", "too_many_devices" or "device_blocked". The engine does
	// not try again on its own then.
	Refusal string `json:"refusal,omitempty"`
	// Account is what the server says of the user's account, for
	// servers that keep accounts: what is used and what is left.
	Account *Account `json:"account,omitempty"`
	// Others are the chains of the profiles the routing rules send
	// destinations through, other than the connected one.
	Others []OtherStatus `json:"others,omitempty"`
	// SOCKS5 is the address the proxy listens on.
	SOCKS5 string `json:"socks5,omitempty"`
	// HTTP is the address the HTTP proxy listens on, where there is one.
	HTTP string `json:"http,omitempty"`
	// TUN is the name of the tunnel device, if there is one.
	TUN string `json:"tun,omitempty"`
	// Network is the network the device was on when the chain was
	// built, as far as that is known.
	Network string `json:"network,omitempty"`
	// Counters since the engine left idle: of what went through the
	// tunnel,
	StreamsOpened uint64 `json:"streams_opened"`
	StreamsFailed uint64 `json:"streams_failed"`
	BytesSent     uint64 `json:"bytes_sent"`
	BytesReceived uint64 `json:"bytes_received"`
	// and of the destinations the routing rules had reached directly,
	// or refused.
	Direct  uint64 `json:"direct"`
	Blocked uint64 `json:"blocked"`
}

// Account is the user's account on the server, as it last said.
type Account struct {
	Name string `json:"name"`
	// Up and Down are what the user has sent and received through the
	// server, on every device, since the count was last reset.
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
	// Quota is how much the user may move, up and down together; 0 for
	// no limit.
	Quota int64 `json:"quota,omitempty"`
	// Expires is when the user's access ends; zero for never.
	Expires time.Time `json:"expires,omitzero"`
	// Hide is what the app is not to show of what is left: "volume" (what
	// the user may still move, and has moved) and "days" (until when).
	Hide []string `json:"hide,omitempty"`
	// Checked is when the server said so.
	Checked time.Time `json:"checked"`
}

// accounter is a stage that can ask its server for the user's account:
// the relay exit.
type accounter interface {
	Account(context.Context) (relay.Account, error)
}

// Engine connects a profile and keeps it connected. It is an actor: the
// goroutine in Run owns its state, and everything else, the methods
// included, sends it messages. The states and what moves between them are
// the table in state.go.
type Engine struct {
	cfg Config
	log *slog.Logger
	// names looks up the servers' names for every chain: one lookup at a
	// time, and the last good addresses where a lookup fails.
	names *names.Resolver
	// freshTallies is what the ways did lately, by network (fresh.go).
	freshTallies freshTallies
	// forcedAt is when the session last had to leave a way (its way
	// down, or not holding): a faster way is not looked for soon after.
	forcedAt atomic.Int64
	// stalledAt is when every way of the session was last silent
	// together: the line stalled; a faster way is not looked for soon
	// after, nor the other ways checked.
	stalledAt atomic.Int64
	// limit is the cap on new connections to each server (limit.go).
	limit limiter
	// saving: the device saves its battery or data (SetSaving).
	saving atomic.Bool
	// browserOff: the settings last given keep the ways off the device's
	// browser stack (ApplyBrowser).
	browserOff atomic.Bool
	// cdnAddrs are the user's own addresses of the CDN (ApplyCDN).
	cdnAddrs atomic.Pointer[[]string]
	hub      *hub
	// publishing orders the status updates (publishStatus).
	publishing sync.Mutex
	// steady is what is known of the ways that hold, by network.
	steady steady
	// logLevel is the least a line must weigh to reach the app, and
	// logGate to be logged anywhere (SetLogLevel).
	logLevel, logGate slog.LevelVar

	commands chan command
	events   chan event
	// stopped is closed when Run returns.
	stopped chan struct{}

	// status is the published copy of the state, for readers, and
	// current the session it is about.
	mu      sync.Mutex
	status  Status
	current uint64
	out     *outbound
	routes  routeCounters
	// others are the current session's other chains, if any.
	others *others
	// proxyHeld is where the system's proxy settings point while the
	// engine has them (sysproxy.go); the run loop's alone.
	proxyHeld heldProxy
	// dns are the DNS carriers of the chains built, for their resolvers.
	dns []*builtDNS
	// netChanged is told when the network changed (Check), so that a
	// wait between two rounds of connecting ends at once.
	netChanged chan struct{}

	// raceMu keeps raced, which is closed when every attempt of the last
	// race of chains has ended. A race starts only then: the attempts of
	// one that a chain won are cancelled, and may take a moment to end,
	// and what one holds must not be held by two (chain.Race).
	raceMu sync.Mutex
	raced  chan struct{}

	// searches keeps when chains were last searched resolvers for, and
	// scan the search asked for through Scan.
	searches searches
	// dnsTried is when each candidate was last asked by a search for
	// more resolvers of a chain that runs (moreResolvers).
	dnsTried triedResolvers
	scan     scanning
	cdnScan  scanning
	// busy is set while a speed test, or a search for a faster way, is
	// under way.
	busy atomic.Bool

	// For tests: shorter waits than a person is given.
	retryFirst, recheckAfter, probeTimeout     time.Duration
	healthInterval, raceAfter, accountInterval time.Duration
	searchTimeout, searchEvery                 time.Duration
	wireGuardSearchTimeout                     time.Duration
	wireGuardCandidates                        func() []netip.AddrPort
	masqueSearchTimeout                        time.Duration
	masqueCandidates                           func(h2 bool) []netip.AddrPort
	dnsKeepEvery                               time.Duration
}

type command struct {
	connect    *connectCommand
	disconnect bool
	// look asks what is connected; swap puts a chain in the place of
	// the one that is (Faster); take gives the session the ways its
	// profile has now (given.go).
	look  chan<- lookReply
	swap  *swapCommand
	take  *takeCommand
	reply chan error
}

type connectCommand struct {
	profile  config.Profile
	settings config.Settings
	options  ConnectOptions
	router   *router.Router
}

// event is what the engine's workers tell it. gen names the connection
// they work for: what a worker of an earlier one says is of no interest.
type event struct {
	gen   uint64
	kind  Event
	chain *chain.Chain // with EventValidated
	index int          // with EventValidated: which of the profile's chains
	err   error        // with EventFailed and EventPathLost
	// refusal, with EventFailed, is why the server turned the user away
	// on every way, if it did.
	refusal string
	net     string       // with EventValidated: the network it was built on
	of      *chain.Chain // with EventPathLost: the chain that was lost
	// report, with EventValidated, is how the ways of its server did,
	// for it to be told; nil for a chain that is not a Novra server's.
	report *relay.Report
}

// New returns an engine. It does nothing until Run is called.
// Names is how the engine looks up its servers' names (tests give it
// their own lookup and memory, before it runs).
func (e *Engine) Names() *names.Resolver { return e.names }

// Logger is the engine's log: what is told to it reaches the log the
// engine keeps, at the level set.
func (e *Engine) Logger() *slog.Logger { return e.log }

func New(cfg Config) *Engine {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	e := &Engine{
		cfg:      cfg,
		hub:      newHub(),
		commands: make(chan command),
		events:   make(chan event),
		stopped:  make(chan struct{}),
		out:      newOutbound(),

		netChanged: make(chan struct{}, 1),

		retryFirst:   retryFirst,
		recheckAfter: recheckAfter,
		probeTimeout: probeTimeout,
		raceAfter:    chain.RaceAfter,

		searchTimeout: searchTimeout,
		searchEvery:   searchEvery,

		wireGuardSearchTimeout: wireGuardSearchTimeout,
		wireGuardCandidates:    func() []netip.AddrPort { return warp.Candidates(wireGuardCandidates) },
		masqueSearchTimeout:    masqueSearchTimeout,
		masqueCandidates: func(h2 bool) []netip.AddrPort {
			if h2 {
				return warp.MASQUEH2Candidates(masqueCandidates)
			}
			return warp.MASQUECandidates(masqueCandidates)
		},
	}
	// What the engine logs, wherever it goes, names no address, and is
	// as much as the settings ask (SetLogLevel).
	e.logLevel.Set(slog.LevelInfo)
	e.logGate.Set(noGate)
	e.log = slog.New(redact.NewHandler(leveled{tee{cfg.Logger.Handler(), e.hub.handler(&e.logLevel)}, &e.logGate}))
	e.names = &names.Resolver{Logger: e.log.With("component", "names")}
	if m, ok := cfg.Memory.(names.Memory); ok {
		e.names.Memory = m
	}
	e.status = Status{State: StateIdle, StateName: StateIdle.String(), Since: time.Now()}
	return e
}

// ErrStopped is returned by the engine's methods once Run has returned, or
// before it was called.
var ErrStopped = errors.New("engine: not running")

// Connect starts connecting a profile, with the settings to run it with.
// It returns once the engine has taken the request: an error if it could
// not, for instance because it is connected already. How connecting went
// is told by Status and to subscribers.
func (e *Engine) Connect(ctx context.Context, p config.Profile, s config.Settings, o ConnectOptions) error {
	e.ApplyBrowser(s.Ways)
	e.ApplyCDN(s.CDN)
	if err := p.Validate(); err != nil {
		return err
	}
	if err := s.Validate(); err != nil {
		return err
	}
	// Asked to connect, the engine looks again for what it found nothing
	// for a short while ago.
	e.searches.forgetNothing()
	// The rules are read now, with the lists they name: a list that
	// cannot be read is said before anything is taken up.
	for _, id := range s.Routing.Outbounds() {
		if id == p.ID {
			continue
		}
		other, ok := o.Others[id]
		if !ok {
			return config.InvalidSettings("routing: a rule sends destinations through the profile %q, which is not there", id)
		}
		if err := other.Validate(); err != nil {
			return config.InvalidSettings("routing: the profile %q: %v", id, err)
		}
	}
	var rules *router.Router
	if !s.Routing.Empty() {
		var err error
		if rules, err = router.NewWith(s.Routing, router.Options{Geo: e.geoFiles()}); err != nil {
			return config.InvalidSettings("routing.%v", err)
		}
	}
	return e.send(ctx, command{connect: &connectCommand{profile: p, settings: s, options: o, router: rules}})
}

// Disconnect takes the connection down and returns when the engine is
// idle. It is an error only where there is nothing to take down.
func (e *Engine) Disconnect(ctx context.Context) error {
	return e.send(ctx, command{disconnect: true})
}

func (e *Engine) send(ctx context.Context, c command) error {
	c.reply = make(chan error, 1)
	select {
	case e.commands <- c:
	case <-e.stopped:
		return ErrStopped
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-c.reply:
		return err
	case <-e.stopped:
		return ErrStopped
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Check has the connection looked at now instead of when it is next due,
// and, while connecting again, the next round made now with the waits
// between rounds short again: for when something says the network
// changed.
func (e *Engine) Check() {
	// On another network, names are asked again.
	e.names.Forget()
	select {
	case e.out.suspect <- struct{}{}:
	default: // a look is due already
	}
	// And one that waits to try again tries now.
	select {
	case e.netChanged <- struct{}{}:
	default:
	}
}

// Status returns the engine's state.
func (e *Engine) Status() Status {
	e.mu.Lock()
	s := e.status
	others := e.others
	e.mu.Unlock()
	s.Others = others.status()
	s.StreamsOpened, s.StreamsFailed = e.out.opened.Load(), e.out.failed.Load()
	s.BytesSent, s.BytesReceived = e.out.sent.Load(), e.out.received.Load()
	s.Direct, s.Blocked = e.routes.direct.Load(), e.routes.blocked.Load()
	return s
}

// attempting notes that an attempt at chain i of session s began (by 1)
// or ended (by -1), and, while s is the session the status is about and
// the engine connects, publishes the chains being tried.
func (e *Engine) attempting(s *session, i int, by int) {
	e.mu.Lock()
	if s.trying == nil {
		s.trying = map[int]int{}
	}
	if s.trying[i] += by; s.trying[i] <= 0 {
		delete(s.trying, i)
	}
	if s.gen != e.current || (e.status.State != StateConnecting && e.status.State != StateReconnecting) {
		e.mu.Unlock()
		return
	}
	var trying []string
	for k := range s.held().Chains {
		if s.trying[k] > 0 {
			trying = append(trying, s.held().Chains[k].Stages())
		}
	}
	e.status.Trying = trying
	e.mu.Unlock()
	e.publishStatus()
}

// Subscribe returns the engine's updates from now on: every change of
// state, and its log. Cancel ends the subscription.
func (e *Engine) Subscribe() *Subscription {
	return e.hub.subscribe()
}

// session is what belongs to one connection, from connect to idle.
type session struct {
	gen      uint64
	settings config.Settings
	options  ConnectOptions
	// has is the profile as the session has it (held).
	has atomic.Pointer[held]

	ctx    context.Context
	cancel context.CancelFunc
	// keep holds what the stages of a chain given up leave for the chain
	// that takes over: the session open over the way that was lost.
	// keep holds the session the chains to a server share (the session
	// stage's), for as long as the engine is connected; a connection
	// left for carrying little begins a new one (small.go).
	keep atomic.Pointer[transport.Keeper]
	// work counts the goroutines of the session: the proxy, and whichever
	// of connector and monitor is running.
	work sync.WaitGroup
	// phase cancels the connector or monitor that is running.
	phase context.CancelFunc

	// trying counts the attempts under way, by chain; e.mu guards it.
	trying map[int]int
	// found is what searches found for chains that connected in the
	// round under way, by chain, to be remembered for the one kept; e.mu
	// guards it.
	found map[int]foundWay
	// index is the chain in use and since when, and lost when chains
	// were lost soon after they connected, by index; e.mu guards lost.
	index int
	since time.Time
	lost  map[int]time.Time
	// network is the network the chain in use was built on.
	network string
	// waysPoke wakes keepWays: a kind of way came to rest, or a way is
	// wanted (needWay).
	waysPoke chan struct{}
	// needWay asks keepWays for another way beside the chosen one at
	// once: the check of the connection got no answer while its ways
	// answer.
	needWay atomic.Bool
	// carriedBig is that the chain in use has carried smallCarried since
	// it was taken (small.go).
	carriedBig atomic.Bool
	// kindOn is the kind of way the session is on, since kindFrom
	// (monitorFor); zero kindFrom: a new connection.
	kindOn   string
	kindFrom time.Time
	// bestPoke wakes keepBest: the session is on a way over DNS again,
	// to be taken off it in the time it takes, not in the time a look
	// that took it off before left.
	bestPoke chan struct{}

	listener net.Listener
	// httpListener is the HTTP proxy's, if there is one.
	httpListener net.Listener
	chain        *chain.Chain
	// router decides what goes through the tunnel; nil when everything
	// does.
	router *router.Router
	// routes is router as connections are routed by: with a way to look
	// names up through the tunnel, where its domain strategy asks for
	// one. Names asked of the resolver are routed by router alone.
	routes *router.Router
	// tun is the tunnel device, if the settings ask for one.
	tun *tunnelDevice
	// others are the chains of the other profiles the rules name.
	others *others
	// handedOver is set when another session took the device over.
	handedOver atomic.Bool
}

// Run runs the engine until ctx is done, then takes down whatever is up
// and returns. It is called once.
func (e *Engine) Run(ctx context.Context) {
	defer close(e.stopped)
	// What the ways did lately outlives the run.
	defer e.keepFresh()
	var (
		state   = StateIdle
		gen     uint64
		s       *session
		waiting []chan error // disconnects waiting for idle
	)
	// apply moves the state machine and publishes the result.
	apply := func(ev Event, change func(*Status)) error {
		next, err := Next(state, ev)
		if err != nil {
			return err
		}
		state = next
		e.mu.Lock()
		e.status.State, e.status.StateName, e.status.Since = next, next.String(), time.Now()
		if next != StateConnecting && next != StateReconnecting {
			e.status.Trying = nil
		}
		if change != nil {
			change(&e.status)
		}
		e.mu.Unlock()
		e.publishStatus()
		return nil
	}
	// teardown ends a session's work and reports when it has all ended.
	teardown := func(s *session, then Event) {
		s.cancel()
		old := e.out.set(nil)
		go func() {
			s.work.Wait()
			// Nothing is left for a chain to come: the session ends
			// here, told to the server over the way still up.
			s.keep.Load().Close()
			if old != nil {
				old.Close()
			}
			if s.chain != nil && s.chain != old {
				s.chain.Close()
			}
			select {
			case e.events <- event{gen: s.gen, kind: then}:
			case <-ctx.Done():
			}
		}()
	}

	for {
		select {
		case <-ctx.Done():
			// Take down what is up, wait for it, and go. This is the
			// one way out of a state that is not in the table: the
			// engine is no more.
			e.holdSystemProxy(nil)
			if s != nil {
				s.cancel()
				s.work.Wait()
				if old := e.out.set(nil); old != nil {
					old.Close()
				}
			}
			e.mu.Lock()
			e.status = Status{State: StateIdle, StateName: StateIdle.String(), Since: time.Now()}
			e.mu.Unlock()
			e.publishStatus()
			for _, w := range waiting {
				w <- nil
			}
			return

		case c := <-e.commands:
			switch {
			case c.connect != nil:
				// Asked while a session is up or coming up, it is a
				// switch: that session gives way to this one.
				var before *session
				ev := EventConnect
				if s != nil && (state == StateConnecting || state == StateConnected || state == StateReconnecting) {
					before, ev = s, EventSwitch
				}
				if err := apply(ev, func(st *Status) {
					st.Profile, st.Name = c.connect.profile.ID, c.connect.profile.Name
					st.Chain, st.Error, st.SOCKS5, st.HTTP, st.TUN, st.Network, st.Trying = "", "", "", "", "", "", nil
					st.Refusal, st.Account, st.Steadiness = "", nil, ""
				}); err != nil {
					c.reply <- err
					continue
				}
				var kept *tunnelDevice
				if before != nil {
					kept = e.handOver(before, c.connect.settings)
					// Its end is told with its own generation, which
					// is past by then.
					teardown(before, EventStopped)
					e.log.Info("switching", "from", before.held().Name, "to", c.connect.profile.Name, "device_kept", kept != nil)
				}
				gen++
				e.out.reset()
				e.routes.reset()
				s = &session{gen: gen, settings: c.connect.settings, options: c.connect.options, router: c.connect.router, waysPoke: make(chan struct{}, 1), bestPoke: make(chan struct{}, 1)}
				s.hold(c.connect.profile)
				e.mu.Lock()
				e.current, e.status.Trying = gen, nil
				e.mu.Unlock()
				s.ctx, s.cancel = context.WithCancel(ctx)
				s.keep.Store(transport.NewKeeper())
				// s is the run loop's, made nil when the session ends:
				// this one is closed.
				ended := s
				context.AfterFunc(s.ctx, func() { ended.keep.Load().Close() })
				s.work.Add(3)
				go e.keepWays(s)
				go e.keepBest(s)
				go e.keepChecking(s)
				err := e.listen(s, kept)
				if err == nil {
					if err = e.holdSystemProxy(s); err != nil {
						s.cancel()
						s.closeListeners()
					}
				} else {
					e.holdSystemProxy(nil)
				}
				if err != nil {
					s.cancel()
					s = nil
					apply(EventFailed, func(st *Status) { st.Error = err.Error() })
					c.reply <- err
					continue
				}
				e.mu.Lock()
				if s.listener != nil {
					e.status.SOCKS5 = s.listener.Addr().String()
				}
				if s.httpListener != nil {
					e.status.HTTP = s.httpListener.Addr().String()
				}
				if s.tun != nil {
					e.status.TUN = s.tun.name
				}
				e.mu.Unlock()
				e.connectorFor(s, s.options.KeepTrying, 0)
				c.reply <- nil

			case c.look != nil:
				if state != StateConnected || s == nil || s.chain == nil {
					c.look <- lookReply{err: ErrNotConnected}
				} else {
					c.look <- lookReply{gen: s.gen, index: s.index, since: s.since, profile: s.held().Profile, settings: s.settings}
				}
				c.reply <- nil

			case c.take != nil:
				if state != StateConnected || s == nil || s.gen != c.take.gen {
					c.reply <- ErrChanged
					continue
				}
				s.take(c.take.profile)
				c.reply <- nil

			case c.swap != nil:
				sw := c.swap
				if state != StateConnected || s == nil || s.chain == nil || s.gen != sw.gen || s.index != sw.index {
					sw.chain.Close()
					c.reply <- ErrChanged
					continue
				}
				old := e.out.set(sw.chain)
				s.chain, s.since = sw.chain, time.Now()
				if sw.why != "" {
					s.index = sw.to
				}
				e.out.ridesOnDNS(s.index >= 0 && s.index < len(s.held().Chains) && s.held().Chains[s.index].OverDNS())
				if e.out.overDNS() {
					s.pokeBest()
				}
				if old != nil {
					old.Close()
				}
				e.keepPins(s.held().ID, sw.chain)
				// The new chain is watched from now; what the watch of
				// the old one may have said is of the old one.
				e.monitorFor(s)
				e.mu.Lock()
				e.status.Chain = sw.chain.String()
				e.mu.Unlock()
				e.publishStatus()
				if sw.why != "" {
					e.log.Info("moved to another way", "profile", s.held().Name, "chain", sw.chain.String(), "why", sw.why)
				} else {
					e.log.Info("moved to the faster way", "profile", s.held().Name, "chain", sw.chain.String())
				}
				c.reply <- nil

			case c.disconnect:
				if state == StateDisconnecting {
					waiting = append(waiting, c.reply)
					continue
				}
				if err := apply(EventDisconnect, nil); err != nil {
					c.reply <- err
					continue
				}
				waiting = append(waiting, c.reply)
				if s == nil {
					// Failed: there is nothing left to take down.
					go func(gen uint64) {
						select {
						case e.events <- event{gen: gen, kind: EventStopped}:
						case <-ctx.Done():
						}
					}(gen)
					continue
				}
				e.holdSystemProxy(nil)
				teardown(s, EventStopped)
			}

		case ev := <-e.events:
			if ev.gen != gen {
				if ev.chain != nil {
					ev.chain.Close()
				}
				continue
			}
			switch ev.kind {
			case EventValidated:
				if state != StateConnecting && state != StateReconnecting {
					ev.chain.Close()
					continue
				}
				s.chain, s.index, s.since, s.network = ev.chain, ev.index, time.Now(), ev.net
				s.kindFrom = time.Time{}
				if old := e.out.set(ev.chain); old != nil {
					old.Close()
				}
				e.out.ridesOnDNS(ev.index >= 0 && ev.index < len(s.held().Chains) && s.held().Chains[ev.index].OverDNS())
				if e.out.overDNS() {
					s.pokeBest()
				}
				apply(EventValidated, func(st *Status) {
					st.Chain, st.Error, st.Network = ev.chain.String(), "", ev.net
				})
				attrs := []any{"profile", s.held().Name, "chain", ev.chain.String()}
				if now := e.Status(); now.SOCKS5 != "" {
					attrs = append(attrs, "socks5", now.SOCKS5)
				}
				if s.tun != nil {
					attrs = append(attrs, "tun", s.tun.name)
				}
				e.log.Info("connected", attrs...)
				e.monitorFor(s)
				if ev.report != nil && !s.settings.NoReport {
					s.work.Add(1)
					go func() {
						defer s.work.Done()
						e.sendReport(s.ctx, ev.chain, ev.report)
					}()
				}

			case EventPathLost:
				if state != StateConnected || ev.of != s.chain {
					// Of a chain that was replaced since.
					continue
				}
				e.log.Warn("the connection was lost; connecting again", "err", ev.err)
				if time.Since(s.since) < shortLived && len(s.held().Chains) > 1 {
					// As where a censor lets a tunnel come up and
					// stops it soon after: the others go first.
					e.log.Info("the chain was lost soon after it connected: the others are tried first for a while", "chain", s.index)
					e.mu.Lock()
					if s.lost == nil {
						s.lost = map[int]time.Time{}
					}
					s.lost[s.index] = time.Now()
					e.mu.Unlock()
				}
				lost := e.out.set(nil)
				s.chain = nil
				apply(EventPathLost, func(st *Status) { st.Chain, st.Error = "", ev.err.Error() })
				if errors.Is(ev.err, errCarriesLittle) {
					// What the session had under way waits on the way
					// that carried little: a new way would take it all
					// over before anything new, over DNS for long. A new
					// session; what was open through the tunnel is lost
					// with the old one, as it was stuck.
					old := s.keep.Swap(transport.NewKeeper())
					stale := lost
					lost = nil
					go func() {
						if stale != nil {
							stale.Close()
						}
						old.Close()
					}()
				}
				e.connectorFor(s, true, time.Duration(s.settings.Reconnect.GiveUpAfterS)*time.Second, lost)

			case EventFailed:
				if state != StateConnecting && state != StateReconnecting {
					continue
				}
				// Everything is taken down; what is left of the
				// session is its name and why it failed. The
				// listener is closed here and now, so that the
				// next connection finds its address free.
				failed := s
				s = nil
				failed.cancel()
				failed.closeListeners()
				e.holdSystemProxy(nil)
				if failed.tun != nil {
					failed.tun.close()
				}
				old := e.out.set(nil)
				go func() {
					failed.work.Wait()
					failed.keep.Load().Close()
					if old != nil {
						old.Close()
					}
				}()
				e.log.Error("not connected", "err", ev.err)
				apply(EventFailed, func(st *Status) {
					st.Chain, st.SOCKS5, st.HTTP, st.TUN, st.Error, st.Refusal, st.Steadiness = "", "", "", "", ev.err.Error(), ev.refusal, ""
				})

			case EventStopped:
				if state != StateDisconnecting {
					continue
				}
				s = nil
				apply(EventStopped, func(st *Status) {
					st.Profile, st.Name, st.Chain, st.Error, st.SOCKS5, st.HTTP, st.TUN, st.Network = "", "", "", "", "", "", "", ""
					st.Refusal, st.Account, st.Steadiness = "", nil, ""
				})
				for _, w := range waiting {
					w <- nil
				}
				waiting = nil
			}
		}
	}
}

// listen opens the session's ingress and starts serving it. Nothing can
// be dialled through it until a chain is up.
func (e *Engine) listen(s *session, kept *tunnelDevice) error {
	s.routes = e.routerFor(s)
	s.others = e.othersFor(s)
	e.keepGeoFresh(s)
	fail := func(err error) error {
		if s.listener != nil {
			s.listener.Close()
		}
		if s.httpListener != nil {
			s.httpListener.Close()
		}
		if kept != nil {
			kept.close()
		}
		return err
	}
	if err := e.serveSOCKS5(s); err != nil {
		return fail(err)
	}
	if err := e.serveHTTP(s); err != nil {
		return fail(err)
	}
	if !s.settings.TUN.Enabled {
		return nil
	}
	tun := kept
	if kept != nil {
		// The device of the session before: what comes in is carried
		// the way this one's rules say from now on.
		route, err := e.tunRoute(s)
		if err != nil {
			return fail(err)
		}
		kept.reroute(route)
	} else {
		var err error
		if tun, err = e.openTUN(s); err != nil {
			return fail(err)
		}
	}
	s.tun = tun
	// The device goes when the session does, unless another session
	// took it over.
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		<-s.ctx.Done()
		if !s.handedOver.Load() {
			tun.close()
		}
	}()
	return nil
}

// handOver ends a session for another that takes its place, and gives
// the other its tunnel device where the other asks for the same: what
// applications send meanwhile stays in the device. It returns the device
// kept, or nil. What is not kept is taken down before it returns, so that
// the other can listen where it listened.
func (e *Engine) handOver(old *session, settings config.Settings) *tunnelDevice {
	var kept *tunnelDevice
	if old.tun != nil && old.tun.fits(settings.TUN) {
		kept = old.tun
		old.handedOver.Store(true)
	}
	if old.listener != nil {
		old.listener.Close()
	}
	if old.httpListener != nil {
		old.httpListener.Close()
	}
	if old.tun != nil && kept == nil {
		old.tun.close()
	}
	return kept
}

// serveHTTP opens the session's HTTP proxy, if the settings ask for one.
func (e *Engine) serveHTTP(s *session) error {
	settings := s.settings.HTTP
	if !settings.On() {
		return nil
	}
	ln, err := net.Listen("tcp", settings.Listen)
	if err != nil {
		return fmt.Errorf("the HTTP proxy cannot listen: %w", err)
	}
	s.httpListener = ln
	dial := &routed{router: s.routes, tunnel: e.out, others: s.others, connected: s.held().ID, log: e.log.With("component", "router"), c: &e.routes}
	proxy := &httpproxy.Server{Dialer: dial, Username: settings.Username, Password: settings.Password, Logger: e.log.With("component", "http")}
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		if err := proxy.Serve(s.ctx, ln); err != nil {
			e.log.Error("the HTTP proxy stopped", "err", err)
		}
	}()
	return nil
}

// serveSOCKS5 opens the session's proxy, if the settings ask for one.
func (e *Engine) serveSOCKS5(s *session) error {
	settings := s.settings.SOCKS5
	if settings.Listen == config.SOCKS5Off {
		return nil
	}
	ln, err := net.Listen("tcp", settings.Listen)
	if err != nil {
		return fmt.Errorf("the SOCKS5 proxy cannot listen: %w", err)
	}
	s.listener = ln
	dial := &routed{router: s.routes, tunnel: e.out, others: s.others, connected: s.held().ID, log: e.log.With("component", "router"), c: &e.routes}
	proxy := &socks5.Server{
		Dialer: dial, PacketDialer: dial, Datagrams: e.out.carriesDatagrams,
		Username: settings.Username, Password: settings.Password,
		Logger: e.log.With("component", "socks5"),
	}
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		if err := proxy.Serve(s.ctx, ln); err != nil {
			e.log.Error("the SOCKS5 proxy stopped", "err", err)
		}
	}()
	return nil
}

// connectorFor starts the goroutine that connects the session's profile.
// What is in stale is closed first: the chain that was lost.
func (e *Engine) connectorFor(s *session, keepTrying bool, giveUpAfter time.Duration, stale ...*chain.Chain) {
	ctx, cancel := context.WithCancel(s.ctx)
	if s.phase != nil {
		s.phase()
	}
	s.phase = cancel
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		for _, c := range stale {
			if c != nil {
				c.Close()
			}
		}
		ev := e.connect(ctx, s, keepTrying, giveUpAfter)
		if ev.kind == EventStopped {
			return // cancelled: whoever cancelled knows
		}
		ev.gen = s.gen
		select {
		case e.events <- ev:
		case <-ctx.Done():
			if ev.chain != nil {
				ev.chain.Close()
			}
		}
	}()
}

// connect tries the profile's chains, the one that connected last on this
// network first, and returns the event that ends the attempt: validated
// with a chain, failed with the reasons, or stopped when ctx ended. The
// chains of a round are raced (chain.Race): the next is started beside
// the ones before when they have had their head start, or at once when
// one fails.
func (e *Engine) connect(ctx context.Context, s *session, keepTrying bool, giveUpAfter time.Duration) event {
	// A change of network told before this is of no wait of this.
	select {
	case <-e.netChanged:
	default:
	}
	split := s.settings.Ways.Kind() == config.WaysSplit
	holds := make([][]string, len(s.held().Chains))
	for i, c := range s.held().Chains {
		holds[i] = chain.Holds(e.cfg.Registry, c)
	}
	// The network of the round being made, for what was found on it.
	network := ""
	// What is searched for ahead of a chain's turn is called off once
	// connecting is over, whichever way.
	ahead, stopAhead := context.WithCancel(ctx)
	defer stopAhead()
	var done tried
	try := func(ctx context.Context, i int) (*chain.Chain, error) {
		// Its first connection waits for the cap, not counted in the
		// time it may take, nor as a failure where another connects
		// meanwhile.
		if err := e.waitCap(ctx, s.held().Chains[i]); err != nil {
			return nil, err
		}
		if e.steady.kindRests(network, s.held().Chains[i], time.Now()) {
			e.steady.triedResting(network, s.held().Chains[i], time.Now())
		}
		e.log.Debug("trying a chain", "chain", i)
		start := time.Now()
		steps := phase.New()
		ctx = phase.With(ctx, steps)
		e.attempting(s, i, 1)
		defer e.attempting(s, i, -1)
		c := e.resolversFor(ctx, s, i, network)
		// The keys of WARP's MASQUE endpoints learned before.
		c = discover.WithMASQUEPins(c, e.recallPins(s.held().ID))
		c = discover.WithMASQUEConnections(c, s.settings.Experimental.MASQUEConnections)
		c, found, err := e.wireGuardFor(ctx, s, i, c, network)
		if err == nil && found.key == "" {
			c, found, err = e.masqueFor(ctx, ahead, s, i, c, network)
		}
		var ch *chain.Chain
		if err == nil {
			bctx, cancel := context.WithTimeout(ctx, buildTimeout)
			ch, err = chain.Build(bctx, e.cfg.Registry, e.envFor(s, s.settings, s.held().Chains[i], split, true), c)
			cancel()
			if err == nil {
				steps.Mark(phase.Up)
				e.noteDNS(s, i, c, ch, network)
			}
		}
		if err == nil {
			if err = e.probe(ctx, ch, s.settings.Health.Targets); err != nil {
				err = fmt.Errorf("%s is up and %w: %w", ch.String(), errCarriesNothing, err)
				ch.Close()
				ch = nil
			}
		}
		if err == nil || ctx.Err() == nil {
			done.add(attempt{index: i, took: time.Since(start), err: err, phases: steps.Milliseconds()})
		}
		switch {
		case err == nil:
			if found.key != "" {
				// Remembered if this chain is the one kept.
				e.mu.Lock()
				if s.found == nil {
					s.found = map[int]foundWay{}
				}
				s.found[i] = found
				e.mu.Unlock()
			}
		case ctx.Err() != nil:
			// Another chain connected first, or connecting was called
			// off: this one did not fail.
			e.log.Debug("a chain was not needed", "chain", i)
		default:
			e.log.Warn("chain failed", "chain", i, "err", err)
		}
		return ch, err
	}

	started := time.Now()
	wait := e.retryFirst
	for round := 1; ; round++ {
		network = ""
		if e.cfg.Network != nil {
			network = e.cfg.Network()
		}
		remembered := ""
		if e.cfg.Memory != nil {
			remembered = e.cfg.Memory.Recall(s.held().ID, network)
		}
		if round == 1 && s.options.First != "" {
			remembered = s.options.First
		}
		// The ways over DNS are tried last, after the others, even
		// those lost lately: they carry little.
		// What the ways did here lately decides their order (fresh.go).
		has := s.held()
		e.userOrdered(has.Profile, network)
		// Those the server no longer gives come after those it does.
		tries := config.DNSLast(has.Chains, config.OldLast(has.Chains, e.lastTheLost(s, has.places(e.orderFresh(has.now(), remembered, network, time.Now())))))
		// The ways that did not hold on this network lately only once
		// the others failed: raced beside them, they would connect
		// first, and be lost again seconds later.
		first, later := e.split(network, s.held().Chains, tries, time.Now())
		if len(first) == 0 {
			first, later = later, nil
		}
		r, ok := e.race(ctx, s, first, holds, try)
		if !ok {
			return event{kind: EventStopped}
		}
		if r.Chain == nil && len(later) > 0 {
			e.log.Info("the ways that did not hold on this network lately are tried, the others having failed", "ways", len(later))
			again, ok := e.race(ctx, s, later, holds, try)
			if !ok {
				return event{kind: EventStopped}
			}
			again.Failures = append(r.Failures, again.Failures...)
			r = again
		}
		won, failed := -1, make([]failureOf, 0, len(r.Failures))
		if r.Chain != nil {
			won = r.Index
		}
		for _, f := range r.Failures {
			failed = append(failed, failureOf{f.Index, f.Err})
		}
		e.noteRace(network, s.held().Chains, won, failed, time.Now())
		if r.Chain != nil {
			if e.cfg.Memory != nil {
				if err := e.cfg.Memory.Remember(s.held().ID, network, s.held().Chains[r.Index].Digest()); err != nil {
					e.log.Debug("which chain connected could not be noted", "err", err)
				}
			}
			e.mu.Lock()
			found := s.found[r.Index]
			s.found = nil
			e.mu.Unlock()
			if m := e.foundMemory(); m != nil && found.key != "" {
				if err := m.RememberFound(s.held().ID, network, found.key, found.values); err != nil {
					e.log.Debug("the way found could not be noted", "err", err)
				}
			}
			e.keepPins(s.held().ID, r.Chain)
			inherit(ctx, r.Chain)
			return event{kind: EventValidated, chain: r.Chain, index: r.Index, net: network,
				report: done.report(s.held().Chains, r.Index, network)}
		}
		errs := make([]error, len(r.Failures))
		for k, f := range r.Failures {
			errs[k] = fmt.Errorf("chain %d: %w", f.Index, f.Err)
		}
		failure := fmt.Errorf("no chain could connect: %w", errors.Join(errs...))
		if refusal := refusalOf(r.Failures); refusal != "" {
			// The server knows the user and will not let them in:
			// knocking again changes nothing until someone changes
			// the user's account.
			return event{kind: EventFailed, err: failure, refusal: refusal}
		}
		if !keepTrying || (giveUpAfter > 0 && time.Since(started) >= giveUpAfter) {
			return event{kind: EventFailed, err: failure}
		}
		e.log.Info("trying again", "in", wait.String(), "round", round)
		select {
		case <-time.After(wait):
			if wait *= 2; wait > retryMax {
				wait = retryMax
			}
		case <-e.netChanged:
			// Where the network was gone or changed, what failed may
			// work now: tried at once, and soon after again.
			e.log.Info("the network changed: trying again now")
			wait = e.retryFirst
		case <-ctx.Done():
			return event{kind: EventStopped}
		}
	}
}

// inherit lets the stages of the chain chosen take over what the chain
// before it left: the session that was open over the way that was lost,
// so that what was open on it goes on over this one.
func inherit(ctx context.Context, ch *chain.Chain) {
	for _, st := range ch.Stages() {
		if h, ok := st.(transport.Inheritor); ok {
			h.Inherit(ctx)
		}
	}
}

// refusalOf returns why the server turned the user away, if every chain
// failed that way: "expired", "used_up", "disabled", "too_many_devices"
// or "device_blocked".
func refusalOf(failures []chain.Failure) string {
	if len(failures) == 0 {
		return ""
	}
	reason := ""
	for _, f := range failures {
		var refused *noise.RefusedError
		if !errors.As(f.Err, &refused) {
			return ""
		}
		switch refused.Reason {
		case noise.Expired:
			reason = "expired"
		case noise.UsedUp:
			reason = "used_up"
		case noise.Disabled:
			reason = "disabled"
		case noise.TooManyDevices:
			reason = "too_many_devices"
		case noise.DeviceBlocked:
			reason = "device_blocked"
		default:
			reason = "refused"
		}
	}
	return reason
}

// race runs one round of chain.Race, once the attempts of the round before
// it, of this session or another, have all ended. It reports false, with
// no chain, when ctx ended first. What the attempts that lost build is
// closed in the session's time: the session is not over until it is.
func (e *Engine) race(ctx context.Context, s *session, tries []int, holds [][]string, try chain.Try) (chain.Result, bool) {
	e.raceMu.Lock()
	before, mine := e.raced, make(chan struct{})
	e.raced = mine
	e.raceMu.Unlock()
	after := func(over <-chan struct{}) {
		s.work.Add(1)
		go func() {
			defer s.work.Done()
			if before != nil {
				<-before
			}
			<-over
			close(mine)
		}()
	}

	if before != nil {
		select {
		case <-before:
		case <-ctx.Done():
			after(closed)
			return chain.Result{Index: -1}, false
		}
	}
	r := chain.Race(ctx, tries, holds, e.raceAfter, try)
	after(r.Done)
	if ctx.Err() != nil {
		if r.Chain != nil {
			r.Chain.Close()
		}
		return chain.Result{Index: -1}, false
	}
	return r, true
}

// closed is a channel that is closed.
var closed = func() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

// lastTheLost moves the chains of tries that were lost soon after they
// connected, within lastFor, to the end, as they were.
func (e *Engine) lastTheLost(s *session, tries []int) []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	var first, last []int
	for _, i := range tries {
		if at, ok := s.lost[i]; ok && time.Since(at) < lastFor {
			last = append(last, i)
		} else {
			first = append(first, i)
		}
	}
	return append(first, last...)
}

// order returns the indexes of chains in the order to try them: the one
// with the remembered digest first, the rest as the profile has them.
func order(chains []config.Chain, remembered string) []int {
	out := make([]int, 0, len(chains))
	first := -1
	if remembered != "" {
		for i, c := range chains {
			if !c.Off && c.Digest() == remembered {
				first = i
				out = append(out, i)
				break
			}
		}
	}
	for i, c := range chains {
		if i != first && !c.Off {
			out = append(out, i)
		}
	}
	return out
}

// probe checks that a chain carries traffic to the internet, by opening a
// stream through it to the first of targets that answers. A stream that
// opens was answered from the far end, and so was one that was refused;
// nothing is sent on it.
func (e *Engine) probe(ctx context.Context, ch *chain.Chain, targets []string) error {
	if len(targets) == 0 {
		return nil
	}
	dialer, err := ch.Dialer()
	if err != nil {
		return err
	}
	var errs []error
	for _, target := range targets {
		dst, err := transport.ParseAddress(target)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, e.probeTimeout)
		conn, err := dialer.DialStream(pctx, dst)
		cancel()
		if err == nil {
			conn.Close()
			return nil
		}
		if transport.CodeOf(err) == transport.DialConnectionRefused {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		errs = append(errs, fmt.Errorf("no stream to %s: %w", target, err))
	}
	return errors.Join(errs...)
}

// monitorFor starts the goroutine that watches the session's chain.
func (e *Engine) monitorFor(s *session) {
	ctx, cancel := context.WithCancel(s.ctx)
	if s.phase != nil {
		s.phase()
	}
	s.phase = cancel
	ch := s.chain
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		e.watchAccount(ctx, s.gen, ch)
	}()
	if s.index >= 0 && s.index < len(s.held().Chains) {
		c, network := s.held().Chains[s.index], s.network
		s.work.Add(1)
		go func() {
			defer s.work.Done()
			e.askHints(ctx, ch, c.Peer(), network)
		}()
		s.work.Add(1)
		go func() {
			defer s.work.Done()
			e.keepGiven(ctx, s, ch, c)
		}()
	}
	s.work.Add(1)
	go e.keepDNS(ctx, s)
	targets := s.settings.Health.Targets
	if len(targets) == 0 {
		return
	}
	interval := time.Duration(s.settings.Health.IntervalS) * time.Second
	if e.healthInterval > 0 {
		interval = e.healthInterval
	}
	var carried func(big bool)
	var little func() bool
	var enough func(uint64) bool
	strict := false
	s.carriedBig.Store(false)
	if s.index >= 0 && s.index < len(s.held().Chains) {
		c, network, chains := s.held().Chains[s.index], s.network, s.held().Chains
		carried = func(big bool) {
			if big {
				s.carriedBig.Store(true)
			}
			e.noteCarried(network, chains, c, big, time.Now())
		}
		need, until := e.mustCarry(network, chains, c, time.Now())
		enough = func(n uint64) bool { return n >= need && !time.Now().Before(until) }
		strict = !c.OverDNS() && e.dnsCarried(network, chains, time.Now())
		// Since when the session is on this kind: moving to another way
		// of the same kind, as when one of its ways is down, does not
		// begin it again; a new connection does.
		if kind := kindOf(c); s.kindFrom.IsZero() || kind != s.kindOn {
			s.kindOn, s.kindFrom = kind, time.Now()
		}
		from := s.kindFrom
		little = func() bool { return e.littleSince(network, chains, c, from) }
	}
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		err := e.monitor(ctx, ch, targets, interval, func() {
			s.needWay.Store(true)
			select {
			case s.waysPoke <- struct{}{}:
			default:
			}
		}, watchNotes{carried: carried, little: little, enough: enough, strict: strict})
		if err == nil {
			return
		}
		select {
		case e.events <- event{gen: s.gen, kind: EventPathLost, err: err, of: ch}:
		case <-ctx.Done():
		}
	}()
}

// watchAccount asks the server of a chain for the user's account now and
// every accountEvery, until ctx is done, and puts what it says in the
// status. A chain without a stage that can ask, or a server that keeps no
// accounts, is asked no more.
func (e *Engine) watchAccount(ctx context.Context, gen uint64, ch *chain.Chain) {
	var asker accounter
	for _, st := range ch.Stages() {
		if a, ok := st.(accounter); ok {
			asker = a
			break
		}
	}
	if asker == nil {
		return
	}
	for {
		actx, cancel := context.WithTimeout(ctx, e.accountTimeout())
		a, err := asker.Account(actx)
		cancel()
		switch {
		case err == nil:
			acc := &Account{Name: a.Name, Up: a.Up, Down: a.Down, Quota: a.Quota, Expires: a.Expires, Hide: a.Hide, Checked: time.Now()}
			e.mu.Lock()
			current := e.current == gen
			if current {
				e.status.Account = acc
			}
			e.mu.Unlock()
			if current {
				e.publishStatus()
			}
		case ctx.Err() != nil:
			return
		case errors.Is(err, errors.ErrUnsupported), transport.CodeOf(err) == transport.DialCommandNotSupported,
			transport.CodeOf(err) == transport.DialNotAllowed:
			return // a server without accounts, or a client without one
		default:
			e.log.Debug("the account could not be asked for", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(e.accountEvery()):
		}
	}
}

func (e *Engine) accountEvery() time.Duration {
	if e.accountInterval > 0 {
		return e.accountInterval
	}
	return accountEvery
}

func (e *Engine) accountTimeout() time.Duration { return accountTimeout }

// monitor watches a chain until ctx is done, and returns an error when the
// chain no longer carries traffic. Every stream that opens through the
// tunnel, and every byte that comes through it, is news of it, so the
// tunnel is only asked when there has been no news for interval, or bad
// news several times running. Where the asking fails while a way of the
// chain's session still answers, slow as it may be, the chain is kept and
// need is called, for another way beside it; it is given up only once no
// way answers, or the asking has failed for stuckFor; but a chain not over
// DNS that has not carried enough since it is watched is given up at once,
// its ways answering or not (small.go). notes say what is noted of what it
// carries.
func (e *Engine) monitor(ctx context.Context, ch *chain.Chain, targets []string, interval time.Duration, need func(), notes watchNotes) error {
	return e.watch(ctx, e.out, ch, targets, interval, need, notes)
}

// watchNotes are what a watch notes of what its chain carries (small.go),
// each nil for nothing: carried is told once it has carried enough
// (enough; smallCarried where that is nil), much; or that it was given up
// having carried less, little. little tells whether the chain's kind was
// noted as one that carries little since the session took it: a chain not
// over DNS whose kind was, a way of it having been lost so, is given up at
// once unless it has carried enough.
type watchNotes struct {
	carried func(big bool)
	little  func() bool
	enough  func(carried uint64) bool
	// strict: a way over DNS carried on the network, and the chain is not
	// one: until it has carried enough, what trickles through it is not
	// news, and it is asked every littleCheck.
	strict bool
}

// errCarriesLittle is why a chain whose kind carries little here is given
// up.
var errCarriesLittle = errors.New("the kind of way in use carries little on this network: its ways were lost having brought little")

// watch is monitor for the chain an outbound dials through; need may be
// nil.
func (e *Engine) watch(ctx context.Context, out *outbound, ch *chain.Chain, targets []string, interval time.Duration, need func(), notes watchNotes) error {
	carried, little, enough := notes.carried, notes.little, notes.enough
	if enough == nil {
		enough = func(n uint64) bool { return n >= smallCarried }
	}
	tick := time.NewTicker(max(min(interval, littleCheck)/4, 10*time.Millisecond))
	defer tick.Stop()
	// A stage whose way was lost and did not come back at once says so,
	// before anything dialled through it fails: it is looked at now.
	for _, st := range ch.Stages() {
		if tr, ok := st.(transport.Troubler); ok {
			go func(trouble <-chan struct{}) {
				for {
					select {
					case <-ctx.Done():
						return
					case <-trouble:
						select {
						case out.suspect <- struct{}{}:
						default:
						}
					}
				}
			}(tr.Trouble())
		}
	}
	seen := out.received.Load()
	// from is what had come through the outbound when the watch began;
	// big that smallCarried has come through the chain since: what came,
	// not what was sent, tells that it carries.
	from, big := out.received.Load(), false
	carriedSince := func() uint64 { return out.received.Load() - from }
	// failing is since when the asking has failed while the ways answer,
	// and again when it is asked next meanwhile; lastAsk when it was last
	// asked, or the watch began.
	var failing, again time.Time
	lastAsk := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-out.suspect:
		case <-tick.C:
			// Bytes that came through the tunnel since the last look are
			// news that it works, as a stream that opens is: a long
			// download over a slow tunnel is not interrupted to ask. Not
			// of a connection that has brought little yet where it is
			// strict: a censor that lets a trickle through after the
			// first kilobytes would keep it so; that is asked every
			// littleCheck (small.go).
			if n := out.received.Load(); n != seen && (big || !notes.strict) {
				seen = n
				out.good()
				if !failing.IsZero() {
					e.log.Info("the connection carries again")
					failing = time.Time{}
				}
			}
			if !big && enough(carriedSince()) {
				big = true
				if carried != nil {
					carried(true)
				}
			}
			if !big && little != nil && !out.overDNS() && little() {
				e.log.Info("ways of the kind in use were lost having brought little, while others answered: it is left, the ways over DNS first", "carried", carriedSince())
				return errCarriesLittle
			}
			// One that has not carried enough yet, where it is strict,
			// is asked every littleCheck, whatever came: a censor that
			// lets a trickle through after the first kilobytes lets
			// streams open late, and every stream that opens is news.
			quiet := out.since() < interval
			if !big && notes.strict {
				quiet = time.Since(lastAsk) < min(interval, littleCheck)
			}
			if !failing.IsZero() && time.Now().Before(again) || failing.IsZero() && quiet {
				continue
			}
		}
		asked := time.Now()
		lastAsk = asked
		err := e.probe(ctx, ch, targets)
		if err != nil && ctx.Err() == nil {
			e.log.Debug("the connection did not answer; asking once more", "err", err)
			select {
			case <-time.After(e.recheckAfter):
			case <-ctx.Done():
				return nil
			}
			err = e.probe(ctx, ch, targets)
		}
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			heard := heardOf(ch)
			// Its ways answered while it was asked: the line carries,
			// only not what the connection carries. Had nothing
			// answered, the line may have stalled: that is not counted.
			if little := carriedSince(); heard.After(asked) && !big && !out.overDNS() {
				e.log.Info("the check of the connection got no answer, and it has carried little since it connected: it is not kept on its ways' answers; connecting again",
					"carried", little, "err", err)
				if carried != nil {
					carried(false)
				}
				return fmt.Errorf("%w: %w", errCarriesLittle, err)
			}
			if !heard.IsZero() && time.Since(heard) < answeredWithin && (failing.IsZero() || time.Since(failing) < stuckFor) {
				if failing.IsZero() {
					failing = time.Now()
					e.log.Info("the check of the connection got no answer, but its ways answer: the connection is kept, and another way is made beside it", "err", err)
					if need != nil {
						need()
					}
				}
				again = time.Now().Add(checkAgain)
				continue
			}
			if !failing.IsZero() && !heard.IsZero() && time.Since(heard) < answeredWithin {
				e.log.Warn("the check of the connection has had no answer for a while, though its ways answer: connecting again", "for", time.Since(failing).Round(time.Second).String())
			}
			return err
		}
		if !failing.IsZero() {
			e.log.Info("the check of the connection is answered again")
			failing = time.Time{}
		}
		out.good()
	}
}
