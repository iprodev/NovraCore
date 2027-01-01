// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/httpproxy"
	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/redact"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

const (
	// buildTimeout bounds connecting one chain, and probeTimeout opening
	// one stream through it to see that it carries traffic.
	buildTimeout = 60 * time.Second
	probeTimeout = 15 * time.Second

	// When every chain has failed, they are tried again at once; once
	// that has happened retryAtOnce times in a row, after a pause of
	// retryFirst, longer by as much each time, to retryMost of them: 1 to
	// 5 s.
	retryAtOnce = 2
	retryFirst  = time.Second
	retryMost   = 5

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
	// RTC, if set, returns the device's own WebRTC while the app has one
	// (transport.Env.RTC), nil while not; the ways.browser setting can
	// leave it unused.
	RTC func() func(ctx context.Context, answer, servers string) (net.Conn, error)

	// look, if set, is what a test's device is on, and inside the resolvers inside the
	// country it asks.
	look   func() netLook
	inside func() []carrier.Endpoint
}

// rtc is the device's WebRTC the chains are given, while the settings
// last given let the browser be used (ApplyBrowser).
func (e *Engine) rtc() func(ctx context.Context, answer, servers string) (net.Conn, error) {
	if e.cfg.RTC == nil || e.browserOff.Load() {
		return nil
	}
	return e.cfg.RTC()
}

// ApplyBrowser takes whether the ways may use the device's browser
// (ways.browser): for the chains built from now on.
func (e *Engine) ApplyBrowser(w config.WaysSettings) {
	e.browserOff.Store(w.Browser == config.BrowserOff)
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
	// Silent says, while the engine connects, that nobody answered in the
	// last round: "all", or "outside", where resolvers inside the country
	// do, and it is the way out of it that is closed.
	Silent string `json:"silent,omitempty"`
	// Error is why the engine failed, or why it is reconnecting.
	Error string `json:"error,omitempty"`
	// Steadiness says whether the ways hold on this network: "moved",
	// the ways to an address of the server were lost seconds after they
	// were made, and others carry the session; "unsteady", they were and
	// no other way carries it. "" while nothing is known amiss.
	Steadiness string `json:"steadiness,omitempty"`
	// Stalled: connected, but nothing comes through the connection now,
	// though something was asked through it: another connection is being
	// made in its place, or the line waited for. A client is not to say
	// that it is connected meanwhile.
	Stalled bool `json:"stalled,omitempty"`
	// LearnOff: the owner of the server connected to has it that how much a network lets a
	// connection carry is not learned, where the user set nothing of it
	// (config.WaysSettings.Learn). A client's switch for it is off then.
	LearnOff bool `json:"learn_off,omitempty"`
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
	// untold are the tries no server was told of yet (told.go).
	untold untold
	// falses is what was found of the addresses applications were given
	// on the local network, by network (falseaddr.go).
	falses falsehoods
	// quicWays are where the QUIC connections of applications went lately. They
	// outlive a session, as those connections do (route.go).
	quicWays router.Ways[quicWay]
	// limits is what the networks were seen to let a connection carry before
	// they stop it, by the kind of way (ports.go).
	limits learnedLimits
	// own is what ways begin with that begin with what is written for the network.
	own ownFirsts
	// takenShorts is which servers take short connections (goshort.go).
	takenShorts takenShorts
	// onNetwork is the network last seen, for a while (networkNow).
	onNetwork networkSeen
	// looks is what was last seen of it, and whether it was another before (netlook.go); and
	// silence, what is known of one on which nothing answers (nothing.go).
	looks   netLooks
	silence silence
	// left are the ways the user left off on lately (leftoff.go).
	left leftWays
	// unmet has one log line a while of what programs ask for while there is no connection.
	unmet *logsum.Unmet
	// forcedAt is when the session last had to leave a way (its way
	// down, or not holding): a faster way is not looked for soon after.
	forcedAt atomic.Int64
	// stalledAt is when every way of the session was last silent
	// together: the line stalled; a faster way is not looked for soon
	// after, nor the other ways checked.
	stalledAt atomic.Int64
	// saving: the device saves its battery or data (SetSaving).
	saving atomic.Bool
	// browserOff: the settings last given keep the ways off the device's
	// browser (ApplyBrowser).
	browserOff atomic.Bool
	// hellos is how the ways through a CDN begin (hellos.go).
	hellos helloNets
	// warp is what is known of the ways to WARP (warp.go).
	warp warpNets
	hub  *hub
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
	// closing are the chains being closed beside what goes on (shut).
	closing sync.WaitGroup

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
	retryFirst, recheckAfter, probeTimeout        time.Duration
	healthInterval, raceAfter, accountInterval    time.Duration
	searchTimeout, warpSearchTimeout, searchEvery time.Duration
	dnsKeepEvery                                  time.Duration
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

		searchTimeout:     searchTimeout,
		warpSearchTimeout: warpSearchTimeout,
		searchEvery:       searchEvery,
	}
	// What the engine logs, wherever it goes, names no address, and is
	// as much as the settings ask (SetLogLevel).
	e.logLevel.Set(slog.LevelInfo)
	e.logGate.Set(noGate)
	e.log = slog.New(redact.NewHandler(leveled{tee{cfg.Logger.Handler(), e.hub.handler(&e.logLevel)}, &e.logGate}))
	e.unmet = logsum.NewUnmet(func() bool { return !e.out.carriesStreams() }, e.log, slog.LevelDebug,
		"not connected: what programs ask for meanwhile is not reached", unmetEvery)
	e.own.silent = logsum.NewGatherer(e.log, slog.LevelInfo, "no answer came to a connection behind packets written for this network", "addresses", unmetEvery)
	e.own.answered = logsum.NewGatherer(e.log, slog.LevelInfo, "a connection behind packets written for this network was answered, and not made", "addresses", unmetEvery)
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
	e.ApplyWARP(s.WARP)
	e.ApplyWays(s.Ways)
	e.ownersSaid(p.Chains)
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
	go e.looksAgain()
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
	// warps are the ways to WARP chains connected over in the round under
	// way, by chain, e.mu guarding them, and warp the one in use, if any.
	warps map[int]warpUse
	warp  *warpUse
	// index is the chain in use and since when, and lost when chains
	// were lost soon after they connected, by index; e.mu guards lost.
	index int
	since time.Time
	lost  map[int]time.Time
	// movedBefore is what the tunnel had moved when the chain in use came
	// into use (stoodOf).
	movedBefore uint64
	// receivedBefore is the same, of what had come.
	receivedBefore uint64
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
	// wholeTried: a whole connection is being tried beside short ones (goshort.go).
	// wholes, for whoever tries them, is when one of each chain was last.
	wholeTried atomic.Bool
	wholes     map[string]time.Time
	// triedAll: each way not over DNS was tried once before the session went to one that is,
	// so that they need not be again at once (keepBest); racing, that they are being tried yet,
	// as in connecting, that one having connected first.
	triedAll, racing atomic.Bool
	// offRace, for whoever connects, calls those off.
	offRace func()
	// kindOn is the kind of way the session is on, since kindFrom
	// (monitorFor); zero kindFrom: a new connection.
	kindOn   string
	kindFrom time.Time
	// bestPoke wakes keepBest: the session is on a way over DNS again,
	// to be taken off it in the time it takes, not in the time a look
	// that took it off before left.
	bestPoke chan struct{}
	// bestTried, for keepBest, is when each way was last measured, by network and chain.
	bestTried map[string]time.Time
	// tell has the server told of what was tried (told.go): true at once.
	tell chan bool
	// itselfTold is, by network and chain, whether the server was told that
	// it answers DNS queries itself there, or that it does not (itself.go);
	// e.mu guards it.
	itselfTold map[string]bool
	// trial lets one connection be made on trial at a time, beside ways
	// that went silent: by the stages, and by the engine (ways.go).
	trial *transport.Gate
	// left are the connections left for answering nothing (dead.go).
	left left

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
	// What the ways did lately outlives the run, and what was learned of the names.
	defer e.keepFresh()
	defer e.endHellos()
	defer e.tellTheRest()
	e.recallFalse()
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
			e.status.Trying, e.status.Silent = nil, ""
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
		e.fateOfChosen(s)
		s.cancel()
		old := e.out.set(nil)
		go func() {
			e.allWithin(func() {
				s.work.Wait()
				e.tellTheRest()
				// Nothing is left for a chain to come: the session ends
				// here, told to the server over the way still up.
				s.keep.Load().Close()
				if old != nil {
					old.Close()
				}
				if s.chain != nil && s.chain != old {
					s.chain.Close()
				}
			})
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
				e.fateOfChosen(s)
				s.cancel()
			}
			old := e.out.set(nil)
			e.allWithin(func() {
				if s != nil {
					s.work.Wait()
				}
				if old != nil {
					old.Close()
				}
				e.closing.Wait()
			})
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
				s = &session{gen: gen, settings: c.connect.settings, options: c.connect.options, router: c.connect.router, waysPoke: make(chan struct{}, 1), bestPoke: make(chan struct{}, 1), tell: make(chan bool, 4), trial: transport.NewGate()}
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
				s.work.Add(5)
				go e.keepTelling(s)
				go e.keepLooking(s)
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
					c.look <- lookReply{gen: s.gen, index: s.index, since: s.since, profile: s.held().Profile, settings: s.settings, warp: s.warp}
				}
				c.reply <- nil

			case c.take != nil:
				if state != StateConnected || s == nil || s.gen != c.take.gen {
					c.reply <- ErrChanged
					continue
				}
				s.take(c.take.profile)
				e.noteHellos(s.held().ID, s.held().now())
				c.reply <- nil

			case c.swap != nil:
				sw := c.swap
				if state != StateConnected || s == nil || s.chain == nil || s.gen != sw.gen || s.index != sw.index {
					e.shut(sw.chain)
					c.reply <- ErrChanged
					continue
				}
				if how := e.stoodOf(s, time.Now()); how.well() {
					e.steady.didWell(s.network, s.held().Chains[s.index], how)
				}
				old := e.out.set(sw.chain)
				inUse(sw.chain)
				s.chain, s.since, s.warp, s.movedBefore, s.receivedBefore = sw.chain, time.Now(), sw.warp, e.out.moved(), e.out.received.Load()
				if sw.why != "" {
					s.index = sw.to
				}
				e.out.ridesOnDNS(s.index >= 0 && s.index < len(s.held().Chains) && s.held().Chains[s.index].OverDNS())
				if e.out.overDNS() {
					s.pokeBest()
				}
				e.shut(old)
				s.tun.connected()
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
				if state == StateConnected && s != nil {
					e.leavesOff(s, time.Now())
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
				e.shut(ev.chain)
				continue
			}
			switch ev.kind {
			case EventValidated:
				if state != StateConnecting && state != StateReconnecting {
					e.shut(ev.chain)
					continue
				}
				s.chain, s.index, s.since, s.network = ev.chain, ev.index, time.Now(), ev.net
				e.mu.Lock()
				s.warp = nil
				if u, ok := s.warps[ev.index]; ok {
					s.warp = &u
				}
				s.warps = nil
				e.mu.Unlock()
				s.kindFrom = time.Time{}
				e.unmet.Say()
				e.shut(e.out.set(ev.chain))
				s.movedBefore, s.receivedBefore = e.out.moved(), e.out.received.Load()
				e.steady.lostLast(ev.net, false)
				e.out.ridesOnDNS(ev.index >= 0 && ev.index < len(s.held().Chains) && s.held().Chains[ev.index].OverDNS())
				if e.out.overDNS() {
					s.pokeBest()
				}
				off := false
				if ev.index >= 0 && ev.index < len(s.held().Chains) {
					off = e.ownerHasOff(s.held().Chains[ev.index].Peer())
				}
				apply(EventValidated, func(st *Status) {
					st.Chain, st.Error, st.Network, st.LearnOff = ev.chain.String(), "", ev.net, off
				})
				attrs := append([]any{"profile", s.held().Name, "chain", ev.chain.String()}, saysOn(ev.net)...)
				if now := e.Status(); now.SOCKS5 != "" {
					attrs = append(attrs, "socks5", now.SOCKS5)
				}
				if s.tun != nil {
					attrs = append(attrs, "tun", s.tun.name)
				}
				e.log.Info("connected", attrs...)
				s.tun.connected()
				e.monitorFor(s)
				s.tellSoon(true)

			case EventPathLost:
				if state != StateConnected || ev.of != s.chain {
					// Of a chain that was replaced since.
					continue
				}
				e.log.Warn("the connection was lost; connecting again", "err", ev.err)
				others := true
				if u := s.warp; u != nil {
					// There are other endpoints for the same chain to go on over.
					e.warpLost(u.network, u.w.Kind, u.way.Endpoint, time.Since(s.since))
					others = e.warpTired(u.network, u.w.Kind)
				}
				e.steady.lostLast(s.network, true)
				how, was := e.stoodOf(s, time.Now()), s.held().Chains[s.index]
				if how.well() && !errors.Is(ev.err, errCarriesLittle) {
					// It works here, and is stopped now and then.
					e.log.Info("the chain did well on this network until it was lost: it is tried first again", "chain", s.index, "lasted", how.lived.Round(time.Second).String(), "carried", how.carried)
					e.steady.didWell(s.network, was, how)
					e.mu.Lock()
					delete(s.lost, s.index)
					e.mu.Unlock()
				} else if e.steady.notWell(s.network, was); others && time.Since(s.since) < shortLived && len(s.held().Chains) > 1 && silenceOf(s.chain) < trialAfter {
					// As where a censor lets a tunnel come up and
					// stops it soon after: the others go first. Not where
					// nothing answered at all: the line may have stalled.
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
				if errors.Is(ev.err, errCarriesLittle) || errors.Is(ev.err, errStuck) {
					// What the session had under way waits on the way
					// that carried little, or nothing: a new way would take it all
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
					st.Refusal, st.Account, st.Steadiness, st.LearnOff = "", nil, "", false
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
	proxy := &httpproxy.Server{Dialer: dial, Username: settings.Username, Password: settings.Password, Logger: e.log.With("component", "http"), Unmet: e.unmet}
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
		Logger: e.log.With("component", "socks5"), Unmet: e.unmet,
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

// What is waited for as it ends: closeMost, a chain that holds what only one
// may (chain.Alone), before another with it is built; raceMost, the attempts of
// the race before; and downMost, everything a connection had, once it is to be
// taken down. What takes longer ends by itself: nobody is to wait for it who
// connects, or disconnects.
const (
	closeMost = time.Second
	raceMost  = time.Second
	downMost  = 2500 * time.Millisecond
)

// shut closes ch, beside what is done next, which it is waited for only where
// ch holds what the next may need, and for no longer than closeMost.
func (e *Engine) shut(ch *chain.Chain) {
	if ch == nil {
		return
	}
	done := make(chan struct{})
	e.closing.Go(func() {
		ch.Close()
		close(done)
	})
	if ch.Alone() {
		within(done, closeMost)
	}
}

// within waits for done, d at the most, and reports whether it was.
func within(done <-chan struct{}, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// allWithin runs down, which waits for all there is to end, and returns once it
// is over, or after downMost.
func (e *Engine) allWithin(down func()) {
	done := make(chan struct{})
	go func() {
		down()
		close(done)
	}()
	if !within(done, downMost) {
		e.log.Warn("not all that the connection had has ended yet; it is waited for no longer", "after", downMost.String())
	}
}

// connectorFor starts the goroutine that connects the session's profile.
// What is in stale is closed first: the chain that was lost.
func (e *Engine) connectorFor(s *session, keepTrying bool, giveUpAfter time.Duration, stale ...*chain.Chain) {
	ctx, cancel := context.WithCancel(s.ctx)
	if s.phase != nil {
		s.phase()
	}
	if s.offRace != nil {
		s.offRace()
		s.offRace = nil
	}
	s.phase = cancel
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		for _, c := range stale {
			e.shut(c)
		}
		ev := e.connect(ctx, s, keepTrying, giveUpAfter)
		if ev.kind == EventStopped {
			return // cancelled: whoever cancelled knows
		}
		ev.gen = s.gen
		select {
		case e.events <- ev:
		case <-ctx.Done():
			e.shut(ev.chain)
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
	e.noteHellos(s.held().ID, s.held().now())
	split := s.settings.Ways.Kind() == config.WaysSplit
	holds := make([][]string, len(s.held().Chains))
	for i, c := range s.held().Chains {
		holds[i] = chain.Holds(e.cfg.Registry, c)
	}
	// Called off by the user, not because a chain connected: what was
	// under way a while counts as not having connected, and what failed
	// in the round is noted here, as a round that ends has it noted.
	outer := ctx
	var decided atomic.Bool
	var failedNow failures
	// Those of the round before that were stopped after their first packets, open yet, where
	// the way may go over short connections (goshort.go).
	var before stoppedWays
	defer before.letGo()
	stopped := func(now *round) event {
		_, silent := now.end(-1)
		for _, w := range silent {
			e.shut(w.ch)
		}
		if failed := failedNow.take(); now.answeredBy() != phase.Nobody {
			e.noteRace(now.network, s.held().Chains, -1, failed, time.Now())
		}
		e.sortOut(now)
		e.saveTries()
		return event{kind: EventStopped}
	}
	trying := func(ctx context.Context, now *round, i int) (*chain.Chain, error) {
		network, anyWay := now.network, now.anyWay
		if e.steady.kindRests(network, s.held().Chains[i], time.Now()) {
			e.steady.triedResting(network, s.held().Chains[i], time.Now())
		}
		this := s.held().Chains[i]
		start := time.Now()
		steps := phase.New()
		ctx = phase.With(ctx, steps)
		// What nothing answers is not waited for long (nothing.go).
		actx, over := whileAnswered(ctx, this, steps)
		defer over()
		// Nor is it said again (heldlog.go).
		log, held := e.log, (*heldLog)(nil)
		if now.again && this.Peer() != "" {
			log, held = heldBack(e.log)
			go held.onceAnswered(actx, steps)
		}
		defer func() {
			if held != nil && steps.Answered() == phase.Nobody {
				if e.own.forget(this); ctx.Err() == nil {
					now.saysAgain()
				}
				return
			}
			held.letOn()
			e.own.say(this)
		}()
		log.Debug("trying a chain", "chain", i)
		e.attempting(s, i, 1)
		defer e.attempting(s, i, -1)
		defer now.begins(i, this, steps)()
		c := e.resolversFor(actx, s, i, network)
		// The keys of WARP's MASQUE endpoints learned before.
		c = discover.WithMASQUEPins(c, e.recallPins(s.held().ID))
		c = discover.WithMASQUEConnections(c, s.settings.Experimental.MASQUEConnections)
		var (
			ch    *chain.Chain
			took  time.Duration
			did   proof
			doubt func()
			err   error
		)
		if roadOf(this) != none {
			// The next forms are in turn already.
			doubt = func() { now.stopped(this, false); now.silentAfter(i, this, false) }
		}
		toWARP, notWARP := discover.WARPOf(c)
		if notWARP == nil {
			// Through one way to WARP after another (warp.go).
			ch, steps, did, err = e.connectWARP(ctx, now.ahead, s, i, c, toWARP, network, func() { now.answers(i) })
			took = time.Since(start)
			now.hears(steps.Answered())
		}
		for tries := 1; notWARP != nil; tries++ {
			bctx, cancel := context.WithTimeout(actx, buildTimeout)
			// One known to be stopped after few packets has its turn after the others:
			// none of those that carry on connected.
			e.takenShort(network, this)
			env, was, fresh := e.envFor(s, s.settings, this, split), before.take(i), e.freshShort(network, this)
			env.Logger = log
			env.Prove = env.Prove && (was == nil || fresh) // it was seen to be stopped
			// Of use over short connections alone it is not taken without: it comes up as
			// soon as any, and would be found to carry little again.
			little, _ := e.broughtLittle(network, s.held().Chains, this, time.Now())
			little = little && e.goesWell(network, this)
			mctx, made := now.making(bctx, steps)
			ch, err = chain.Build(mctx, e.cfg.Registry, env, c)
			for _, why := range []error{errHangs, errNothing} {
				if err != nil && errors.Is(context.Cause(mctx), why) {
					err = why
				}
			}
			made()
			cancel()
			if err == nil {
				steps.Mark(phase.Up)
				e.noteDNS(s, i, c, ch, network)
				if !e.noteTakes(this, ch) && little {
					e.log.Info("the server takes no short connections: the ways that brought little wait for those over DNS", "chain", i)
					was.letGo()
					e.shut(ch)
					return nil, errNoShorts
				}
			}
			took = time.Since(start)
			if err != nil {
				was.letGo()
				break
			}
			if was != nil && e.shortFromNow(ctx, s, network, this, ch, was) {
				e.shut(ch)
				ch = nil
				continue
			}
			now.answers(i)
			if tries == 1 {
				now.came(i)
			}
			most := knob(&provesRace)
			if fresh {
				most = knob(&provesShort)
			}
			did, err = e.probeAndProveIn(ctx, ch, s.settings.Health.Targets, most, doubt)
			if fresh && ctx.Err() == nil && !e.shortsDo(network, this, ch, did, anyWay) {
				e.shut(ch)
				now.broughtLittle(i)
				return nil, errShortsToo
			}
			if errors.Is(err, errChoked) {
				now.silentAfter(i, this, true)
				now.stoppedSoon(this, shownOf(ch), did)
			}
			if !errors.Is(err, errChoked) || anyWay || tries == helloTries || !e.anotherName(network, this, ch) {
				break
			}
			e.shut(ch)
			now.renamed(i)
			ch, err = nil, nil
		}
		if ch != nil {
			if errors.Is(err, errChoked) && anyWay {
				quiet(ch, false)
				if e.probe(ctx, ch, s.settings.Health.Targets) == nil {
					did.health, err = healthUnknown, nil
				}
			}
			if err != nil && !errors.Is(err, errChoked) {
				took = time.Since(start)
				e.shut(ch)
				ch = nil
			}
		}
		givenUp := err != nil && outer.Err() != nil && !decided.Load() && took >= givenUpAfter && this.Peer() != ""
		switch {
		case err == nil || errors.Is(err, errChoked):
			// It connected: what becomes of it is told once it is known.
			a := attempt{took: took, phases: steps.Milliseconds(), proof: did, shown: shownOf(ch)}
			if err == nil {
				now.answers(i)
				now.connected(i, a)
			}
			a.proof.health = healthUnknown
			e.madeWay(s, network, this, a)
		case ctx.Err() == nil:
			if e.helloFailed(network, this, err, steps.Milliseconds(), now.besides(i, start)) {
				now.stopped(this, why(err) == "reset")
			}
			e.failedTry(s, now, this, attempt{took: took, err: err, phases: steps.Milliseconds()})
			failedNow.add(failureOf{i, err})
		case givenUp:
			if now.answeredBy() != phase.Nobody {
				e.steady.notWell(network, this)
				e.note(network, this, failedOnce, time.Now())
			}
			e.failedTry(s, now, this, attempt{took: took, err: errGivenUp, phases: steps.Milliseconds()})
			e.saveTries()
		}
		switch {
		case err == nil:
		case givenUp:
			e.log.Info("connecting was called off while a chain was tried: it counts as one that did not connect", "chain", i,
				"steps", steps.String(), "took", took.Round(100*time.Millisecond).String())
		case errors.Is(err, errChoked):
			// Kept open until the round is over, to see whether it answers
			// again.
			e.log.Warn("a chain connected, and then nothing more came through it", append([]any{"chain", i, "steps", steps.String()}, did.attrs()...)...)
			now.stopped(this, false)
			now.went(i, ch, did)
			ch = nil
		case ctx.Err() != nil:
			// Another chain connected first, or connecting was called
			// off soon: this one did not fail.
			if roadOf(this) != none && showsItself(this) && standsStill(steps) && now.besides(i, time.Now().Add(-stillFor)) {
				// But it stood still while the other connected.
				e.knownOf(network, this).Stopped()
			}
			if outer.Err() == nil && time.Since(start) >= e.raceAfter && !now.didConnect(i) && !now.wasLeft() {
				// Nor did it connect in the time it had before the other.
				e.steady.notWell(network, this)
			}
			log.Debug("a chain was not needed", "chain", i)
		default:
			if held == nil {
				e.own.say(this)
			}
			log.Warn("chain failed", "chain", i, "err", err, "steps", steps.String(), "took", took.Round(100*time.Millisecond).String())
		}
		return ch, err
	}

	started := time.Now()
	// one makes a round, now, the round-th on this network, in ctx: over, with ev the event
	// that ends the attempt; or no chain connected, and there is to be another.
	one := func(ctx context.Context, now *round, round int) (ev event, over bool) {
		network := now.network
		try := func(ctx context.Context, i int) (*chain.Chain, error) { return trying(ctx, now, i) }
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
		tries := e.shortLast(network, has.Chains, has.places(e.orderAll(has.now(), remembered, network, time.Now())), time.Now())
		tries = config.DNSLast(has.Chains, config.OldLast(has.Chains, e.lastTheLost(s, tries)))
		// The ways that did not hold on this network lately only once
		// the others failed: raced beside them, they would connect
		// first, and be lost again seconds later.
		// But one that did well here until it was lost goes first, whatever
		// else is known of it, and has another turn after the others (well.go);
		// and before all the one the user chose, or else the one left off on here a
		// little ago (leftoff.go).
		var ahead, well []int
		i := -1
		if round == 1 && s.options.First != "" {
			i = slices.IndexFunc(has.Chains, func(c config.Chain) bool { return c.Digest() == s.options.First })
		} else {
			i = e.leftOffOn(has.Profile, network, tries, time.Now())
			well = e.steady.thoseThatDidWell(network, s.held().Chains, tries, time.Now())
		}
		if slices.Contains(tries, i) {
			ahead = []int{i}
			well = slices.DeleteFunc(well, func(o int) bool { return o == i })
		}
		tries = slices.DeleteFunc(tries, func(i int) bool { return slices.Contains(ahead, i) || slices.Contains(well, i) })
		first, later := e.split(network, s.held().Chains, tries, time.Now())
		if len(first) == 0 {
			first, later = later, nil
		}
		if first = slices.Concat(well, first); len(first) > len(well) {
			first = append(first, well...)
		}
		first = slices.Concat(ahead, first)
		// Those over DNS have a race of their own beside the others' (withDNS).
		overDNS := slices.DeleteFunc(slices.Clone(first), func(i int) bool { return !s.held().Chains[i].OverDNS() })
		first = slices.DeleteFunc(first, func(i int) bool { return s.held().Chains[i].OverDNS() })
		of := func(i int) config.Chain { return s.held().Chains[i] }
		inTurn := func(i int) bool {
			return remembered != "" && of(i).Digest() == remembered || slices.Contains(well, i) || slices.Contains(ahead, i)
		}
		// Where they are stopped after few packets, one after another, one is made again
		// over short connections meanwhile.
		// (The others may go on once connected over DNS: they end with connecting only where
		// that comes to nothing, or another way of theirs connects.)
		rctx, enough := context.WithCancel(s.ctx)
		withConnecting := context.AfterFunc(ctx, enough)
		shortUp := make(chan struct{})
		short := e.shortBeside(rctx, s, now, network, s.held().Chains, slices.Concat(first, later), &before, try, func() {
			close(shortUp)
			enough()
		})
		s.work.Go(func() { e.callOffWhatHangs(rctx, now) })
		little := func(i int) bool {
			little, _ := e.carriesLittle(network, s.held().Chains, of(i), time.Now())
			return little
		}
		known := map[int]bool{}
		for _, i := range first {
			known[i] = little(i)
		}
		// One that is since the round began (errNoShorts) comes after those over DNS: it is not
		// tried in this race.
		since := func(i int) bool { return !known[i] && little(i) }
		turn := but(e.turns(network, now, of, first, inTurn), func(i int) bool { return !since(i) })
		tryFirst := func(ctx context.Context, i int) (*chain.Chain, error) {
			if since(i) {
				return nil, errNoShorts
			}
			return try(ctx, i)
		}
		// beside races tries, and takes the way made over short connections beside them where
		// that is up first; lastShort, once they all came to nothing, waits for the last of
		// those; and noShort has none be waited for.
		tookShort := func(o raced) raced {
			if w := <-short.ended; w.Chain != nil {
				for _, f := range failedNow.take() {
					o.Failures = append(o.Failures, chain.Failure{Index: f.index, Err: f.err})
				}
				o.Chain, o.Index, o.ok, o.overShort = w.Chain, w.Index, true, true
			}
			return o
		}
		lastShort := func(o raced) raced {
			close(short.last)
			return tookShort(o)
		}
		noShort := func() {
			enough()
			s.work.Go(func() {
				if w := <-short.ended; w.Chain != nil {
					e.shut(w.Chain)
				}
			})
		}
		// Once one over DNS has the session the next of the others is begun sooner (ways.go).
		onDNS := make(chan struct{})
		pace := chain.Pace{After: e.raceAfter, Sooner: knob(&quickAfter), From: onDNS}
		beside := func(tries []int, turn func(int) chain.Turn, try chain.Try) (o raced) {
			o.Result, o.ok = e.raceAt(rctx, s, tries, holds, turn, pace, try)
			up := false
			select {
			case <-shortUp:
				up = true
			default:
			}
			switch {
			case o.Chain != nil, !o.ok && !up:
				noShort()
			case up:
				o = tookShort(o)
			}
			if o.Chain != nil {
				decided.Store(true)
			}
			return o
		}
		others := make(chan raced, 1)
		s.work.Go(func() { others <- beside(first, turn, tryFirst) })
		// noted takes what the round says of the ways that were tried in it, r being how it
		// ended; and returns those that went silent, where none connected.
		noted := func(o raced) (silent []silentWay) {
			r := o.Result
			failed := make([]failureOf, 0, len(r.Failures))
			for _, f := range r.Failures {
				if f.Index == r.Index || slices.ContainsFunc(failed, func(o failureOf) bool { return o.index == f.Index }) {
					continue // it had another turn
				}
				if errors.Is(f.Err, errNoShorts) || errors.Is(f.Err, errShortsToo) {
					continue // it came up, and was not wanted
				}
				failed = append(failed, failureOf{f.Index, f.Err})
				if r.Chain != nil {
					// Another connected where it did not.
					e.steady.notWell(network, s.held().Chains[f.Index])
				}
			}
			failedNow.take()
			if now.answeredBy() != phase.Nobody {
				e.noteRace(network, s.held().Chains, -1, failed, time.Now())
			}
			won, silent := now.end(r.Index)
			if r.Chain != nil && !o.overShort {
				e.noteTry(network, s.held().Chains, r.Index, won, time.Now())
			}
			return silent
		}
		o, byDNS := e.withDNS(ctx, s, overDNS, holds, try, others, shortUp, tookShort)
		if byDNS.Chain != nil {
			// Connected over DNS. The others are not called off: the first of them to connect
			// has the session.
			decided.Store(true)
			withConnecting()
			close(onDNS)
			s.offRace = enough
			e.noteTry(network, s.held().Chains, byDNS.Index, now.how(byDNS.Index), time.Now())
			s.racing.Store(true)
			s.work.Go(func() {
				defer s.racing.Store(false)
				o := <-others
				if o.ok && o.Chain == nil {
					o = lastShort(o)
				}
				enough()
				e.settle(s.ctx, s, network, now, noted(o))
				e.offDNSBy(s, byDNS.Index, o)
			})
			e.rememberOf(s, network, byDNS.Index)
			e.keepPins(s.held().ID, byDNS.Chain)
			inherit(ctx, byDNS.Chain)
			return event{kind: EventValidated, chain: byDNS.Chain, index: byDNS.Index, net: network}, true
		}
		if o.Chain != nil {
			decided.Store(true)
		}
		if o.ok && o.Chain == nil && len(later) > 0 {
			e.log.Info("the ways that did not hold on this network lately are tried, the others having failed", "ways", len(later))
			again := beside(later, e.turns(network, now, of, later, inTurn), try)
			again.Failures = append(o.Failures, again.Failures...)
			o = again
		}
		if o.ok && o.Chain == nil {
			if o = lastShort(o); o.Chain != nil {
				decided.Store(true)
			}
		}
		enough()
		if !o.ok || ctx.Err() != nil {
			e.shut(o.Chain)
			return stopped(now), true
		}
		r := o.Result
		silent, overLittle := noted(o), now.littles()
		if r.Chain == nil {
			before.keep(silent, func(i int) bool { return e.shortable(network, of(i)) != nil })
		} else {
			e.settle(s.ctx, s, network, now, silent)
		}
		if r.Chain == nil && len(silent)+len(overLittle) > 0 {
			// Every way that came up was stopped after its first packets, or
			// brought too little over short connections, and no other did:
			// the one that carried the most is taken all the same. Made again
			// each time it is stopped, it carries a little.
			slices.SortStableFunc(silent, func(a, b silentWay) int { return cmp.Compare(b.p.came, a.p.came) })
			tries := make([]int, len(silent))
			for k, w := range silent {
				tries[k] = w.index
			}
			for _, i := range overLittle {
				if !slices.Contains(tries, i) {
					tries = append(tries, i)
				}
			}
			e.log.Info("every way that connected was stopped after its first packets: one is taken all the same, to be made again each time", "ways", len(tries))
			anyway := newRound()
			anyway.network, anyway.ahead, anyway.anyWay = network, now.ahead, true
			again, ok := e.race(ctx, s, tries, holds, nil, func(ctx context.Context, i int) (*chain.Chain, error) { return trying(ctx, anyway, i) })
			if again.Chain != nil {
				// The others were stopped as well, where nothing comes on them still.
				before.told(func(w *silentWay) {
					if silentSince(s.ctx, w.ch, w.p.heard) {
						e.limitProved(network, of(w.index), attempt{err: errChoked, proof: w.p})
					}
				})
			}
			before.letGo()
			if !ok {
				return stopped(anyway), true
			}
			decided.Store(again.Chain != nil)
			_, silent = anyway.end(again.Index)
			e.settle(s.ctx, s, network, anyway, silent)
			failedNow.take()
			again.Failures = append(r.Failures, again.Failures...)
			r = again
		}
		if r.Chain != nil {
			e.rememberOf(s, network, r.Index)
			e.keepPins(s.held().ID, r.Chain)
			inherit(ctx, r.Chain)
			return event{kind: EventValidated, chain: r.Chain, index: r.Index, net: network}, true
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
			return event{kind: EventFailed, err: failure, refusal: refusal}, true
		}
		if !keepTrying || (giveUpAfter > 0 && time.Since(started) >= giveUpAfter) {
			e.sortOut(now)
			e.saveTries()
			return event{kind: EventFailed, err: failure}, true
		}
		return event{}, false
	}
	// rounds makes one after another, until one ends the attempt, with ev; or the device came
	// to be on another network in the middle of one, left.
	rounds := func() (ev event, left bool) {
		// What is searched for ahead of a chain's turn is called off once
		// connecting is over, whichever way.
		ahead, stopAhead := context.WithCancel(ctx)
		defer stopAhead()
		failedRounds := 0 // in a row, on this network
		for round := 1; ; round++ {
			now, within, done := e.beginRound(ctx)
			now.ahead, now.again = ahead, round > 1 && e.wasSilent(now.network)
			ev, over := one(within, now, round)
			done()
			e.sortOut(now)
			switch {
			case now.wasLeft() && ctx.Err() == nil && (!over || ev.kind == EventStopped):
				return ev, true
			case over:
				return ev, false
			}
			e.tellSilence(ctx, s, now)
			failedRounds++
			wait := time.Duration(min(max(failedRounds-retryAtOnce, 0), retryMost)) * e.retryFirst
			e.log.Info("trying again", "in", wait.String(), "round", round)
			select {
			case <-time.After(wait):
			case <-e.netChanged:
				// Where the network was gone or changed, what failed may
				// work now: tried at once, and soon after again.
				e.log.Info("the network changed: trying again now")
				failedRounds = 0
			case <-ctx.Done():
				return stopped(now), false
			}
		}
	}
	for {
		ev, left := rounds()
		if !left {
			return ev
		}
		e.log.Info("the device is on another network, and no way connected yet: they are tried from the start")
		before.letGo()
	}
}

// rememberOf remembers chain i of s as the one that connected on network.
func (e *Engine) rememberOf(s *session, network string, i int) {
	e.setLeft(network, nil, time.Now())
	if e.cfg.Memory == nil {
		return
	}
	if err := e.cfg.Memory.Remember(s.held().ID, network, s.held().Chains[i].Digest()); err != nil {
		e.log.Debug("which chain connected could not be noted", "err", err)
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
func (e *Engine) race(ctx context.Context, s *session, tries []int, holds [][]string, turn func(int) chain.Turn, try chain.Try) (chain.Result, bool) {
	return e.raceAt(ctx, s, tries, holds, turn, chain.Pace{After: e.raceAfter}, try)
}

// raceAt is race at a pace of its own.
func (e *Engine) raceAt(ctx context.Context, s *session, tries []int, holds [][]string, turn func(int) chain.Turn, pace chain.Pace, try chain.Try) (chain.Result, bool) {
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
		late := time.NewTimer(raceMost)
		defer late.Stop()
		select {
		case <-before:
		case <-late.C:
			// What it holds may be what one chain has at a time: such a
			// chain waits on, or until there is no other left to try.
			e.log.Info("an attempt of the last round has not ended yet; it is waited for no longer")
			turn = but(turn, func(i int) bool {
				select {
				case <-before:
					return true
				default:
					return i >= len(holds) || len(holds[i]) == 0
				}
			})
		case <-ctx.Done():
			after(closed)
			return chain.Result{Index: -1}, false
		}
	}
	r := chain.RaceAt(ctx, tries, holds, turn, pace, try)
	after(r.Done)
	if ctx.Err() != nil {
		e.shut(r.Chain)
		return chain.Result{Index: -1}, false
	}
	return r, true
}

// but is turn, nil for each in its place, where may says that a chain may be
// started, which is not yet elsewhere.
func but(turn func(int) chain.Turn, may func(int) bool) func(int) chain.Turn {
	return func(i int) chain.Turn {
		switch {
		case !may(i):
			return chain.NotYet
		case turn == nil:
			return chain.InTurn
		}
		return turn(i)
	}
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
	var notes watchNotes
	s.carriedBig.Store(false)
	if s.index >= 0 && s.index < len(s.held().Chains) {
		c, network, chains := s.held().Chains[s.index], s.network, s.held().Chains
		notes.carried = func(big bool) {
			if big {
				s.carriedBig.Store(true)
			}
			e.noteCarried(network, chains, c, big, time.Now())
		}
		need, until := e.mustCarry(network, chains, c, time.Now())
		// What it was filled with as it was made counts (prove.go).
		filled := uint64(0)
		if carriedFill(ch) {
			filled = transport.ProofSize
		}
		notes.enough = func(n uint64) bool { return n+filled >= need && !time.Now().Before(until) }
		notes.strict = !c.OverDNS() && e.dnsCarried(network, chains, time.Now())
		// Since when the session is on this kind: moving to another way
		// of the same kind, as when one of its ways is down, does not
		// begin it again; a new connection does.
		if kind := kindOf(c); s.kindFrom.IsZero() || kind != s.kindOn {
			s.kindOn, s.kindFrom = kind, time.Now()
		}
		from := s.kindFrom
		notes.little = func() bool {
			if _, short := e.overShort(network, c); short {
				return false // each of its connections is to bring little (goshort.go)
			}
			return e.littleSince(network, chains, c, from)
		}
		// Only a session that can go on over another way, or a new
		// connection, is left so soon: the streams of any other chain end
		// with it, and it says nothing of whether its way answers.
		if index := s.index; c.Peer() != "" && shares(ch) {
			notes.dead = func(why error) error { return e.leaveDead(ctx, s, ch, index, why) }
			notes.deadNot = s.left.notBefore
			notes.stopped = func(own transport.OwnWay) { e.wayStopped(s, network, c, own) }
		}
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
		}, notes)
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
	// dead leaves the chain, what is asked through it getting no answer
	// (dead.go): it returns nil once the session was moved off it, or why
	// it is to be made again. Not before deadNot.
	dead    func(why error) error
	deadNot func() time.Time
	// stopped counts a way of the chain as stopped by the network: another
	// connection in its place answered what it did not.
	stopped func(own transport.OwnWay)
}

// instead has another connection made in the place of ch's way, which says
// its own small words while what is asked gets no answer, and returns a
// function that tells, once something was answered, whether it was that one
// that answered, and has the way before counted. One that is silent the
// stage itself makes again, and tells whether the line stalled. And one that a device
// slept through is gone for that, which says nothing of the network (sleptThrough); so is
// one on which nothing was heard for wokeAfter, though it is not known to owe anything,
// where the device's own clock went on meanwhile.
func (n watchNotes) instead(ch *chain.Chain) (answered func()) {
	before, had := ownOf(ch)
	if n.stopped == nil || !had || before.Silent >= time.Second || !freshen(ch) || sleptThrough(before) || time.Since(before.Heard) >= wokeAfter {
		return func() {}
	}
	return func() {
		if own, ok := ownOf(ch); ok && !own.Made.Equal(before.Made) {
			n.stopped(before)
		}
	}
}

// wokeAfter is longer than a way in use, through which something is asked, goes without a
// word unless it is silent: it is pinged a second after what is asked went on it.
const wokeAfter = 10 * time.Second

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
	// What applications ask is looked at more often, where the chain can be
	// left for another way; not before looked, once a check of it was
	// answered though what was asked was not, nor over DNS, where answers
	// take seconds.
	var asks <-chan time.Time
	if notes.dead != nil {
		quick := time.NewTicker(knob(&deadLook))
		defer quick.Stop()
		asks = quick.C
	}
	var looked, lookedAt time.Time
	wait := knob(&deadAgain)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-asks:
			now := time.Now()
			trip := chainRTT(ch)
			if out.overDNS() {
				trip = 0 // that has times of its own
			}
			out.asks.over(trip)
			since, dead := out.asks.dead(now, out.moved())
			if !dead || out.overDNS() || now.Before(looked) || now.Before(notes.deadNot()) {
				continue
			}
			if out.asks.lastAnswer().After(lookedAt) {
				wait = knob(&deadAgain)
			}
			lookedAt = now
			answered := notes.instead(ch)
			err := e.askAll(ctx, ch, targets, knob(&deadProbe))
			switch {
			case ctx.Err() != nil:
				return nil
			case err == nil || out.asks.lastAnswer().After(now):
				// It answers, only not what was asked; or another
				// connection does in its place.
				if err == nil {
					answered()
					e.log.Debug("what is asked through the connection gets no answer, but the check of it does", "for", time.Since(since).Round(100*time.Millisecond).String())
					out.good()
					out.asks.reset(time.Now(), out.moved())
				}
				looked, lookedAt = time.Now().Add(wait), time.Now()
				wait = min(2*wait, deadAgainMax)
				continue
			case silenceOf(ch) >= trialAfter-time.Second:
				// Its ways are silent too: whether they are stopped or
				// the line stalls is told by a way made beside them
				// (keepWays).
				e.log.Debug("what is asked through the connection gets no answer, its ways silent too", "for", time.Since(since).Round(100*time.Millisecond).String())
				looked = time.Now().Add(knob(&deadAgain))
				continue
			}
			e.log.Debug("what is asked through the connection gets no answer, nor does the check of it", "for", time.Since(since).Round(100*time.Millisecond).String(), "err", err)
			// Its ways answered meanwhile, and it has carried little: its
			// kind carries little here (small.go).
			if little := carriedSince(); !big && !enough(little) && heardOf(ch).After(now) {
				e.log.Info("what is asked through the connection gets no answer though its ways answer, and it has carried little since it connected: connecting again", "carried", little, "err", err)
				if carried != nil {
					carried(false)
				}
				return fmt.Errorf("%w: %w", errCarriesLittle, err)
			}
			return notes.dead(err)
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
			answered := func() {}
			if heardOf(ch).After(asked) {
				// Its ways answer, only not what is asked: the same
				// way made again may.
				answered = notes.instead(ch)
			}
			select {
			case <-time.After(e.recheckAfter):
			case <-ctx.Done():
				return nil
			}
			if err = e.probe(ctx, ch, targets); err == nil {
				answered()
			}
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
