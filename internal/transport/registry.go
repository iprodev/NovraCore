// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/udpway"
	"github.com/iprodev/novracore/internal/warp/places"
	"github.com/iprodev/novracore/internal/wire"
)

// Errors returned by Registry and DecodeOptions.
var (
	ErrDuplicate  = errors.New("transport: stage already registered")
	ErrUnknown    = errors.New("transport: unknown stage")
	ErrBadSpec    = errors.New("transport: invalid stage spec")
	ErrBadOptions = errors.New("transport: invalid stage options")
)

// Env carries what every stage may need from its surroundings.
type Env struct {
	Logger *slog.Logger
	// Names, if set, looks up the names of servers: one lookup for all
	// the ways that ask at once, and a name's last good addresses where
	// its lookup fails (names.Resolver). Unset, the system looks up.
	Names *names.Resolver
	// CDN, if set, returns how a way through a CDN is to reach it on the
	// network the device is on now.
	CDN func() CDNWays
	// WARP, if set, returns what an exit to WARP goes by.
	WARP func() WARPWays
	// Keep, if set, holds what the stages of the engine's chains have
	// together (Keeper).
	Keep *Keeper
	// Split asks the stages that carry a session over several ways to
	// send its bytes over all of them, not only the best.
	Split bool
	// Renew asks the stages that carry a session that can move to make
	// their connection anew now and then (Renewal).
	Renew Renewal
	// Lanes asks the stages that carry sessions that can move, over a
	// way not over DNS, for that many of them, each over a connection of
	// its own, a new stream going on the least busy: what one connection
	// carries arrives in order, so a stream on a connection that carries
	// a download waits behind it. 0 or 1: one.
	Lanes int
	// Ways, if set, is told by the stages that carry a session over a
	// way of their own of each such way they make and lose, and of each
	// that held HeldAfter: for the engine to tell ways that hold from
	// those a network lets be made and then stops.
	Ways func(WayNews)
	// PortLimits, if set, is what was learned, on the network the device is
	// on, of how many packets one of a server's ports lets through before
	// the network stops it: a way that can go on over another leaves each
	// before.
	PortLimits func() *udpway.Limits
	// Sizes, if set, is how large the packets of a way over QUIC are to be there, where larger
	// ones were lost.
	Sizes func() *udpway.Sizes
	// H3Limits is the same of a way over HTTP/3, whose server has one port: what is
	// left for another there is the device's own.
	H3Limits func() *udpway.Limits
	// Firsts, if set, are the packets written for that network to go ahead of a way over
	// UDP that is to begin with them (udpway.FirstOwn).
	Firsts func() Firsts
	// Limits, if set, is what was learned there of how much a connection over TCP of a
	// way of this kind carries before the network stops it: it is made anew before.
	Limits func() *limits.Limits
	// Beside: the chain is made beside the one in use, or to see how it does: its way is
	// one connection, and not many short ones (limits.Limits.Short), until the chain is the
	// one in use (InUse). Whole: it never is made of short ones.
	Beside, Whole bool
	// Seats counts the device's connections over this way of the server's, where that lets
	// it have only so many.
	Seats *Seats
	// Trial lets one connection made on trial through at a time, of all the
	// stages' that carry the session, and the engine's own.
	Trial *Gate
	// Prove has the stage's first way filled by its server, so that it can
	// be told whether it carries more than the first bytes a network lets
	// through (Prover).
	Prove bool
	// ProveSize is with how many bytes, where more than ProofSize; a server that
	// fills a way with no more than that is asked for as much.
	ProveSize uint64
	// HeldAfter, if set, is how long a way is up and answering before
	// Ways is told it held.
	HeldAfter time.Duration
	// System, if set, returns the resolvers of the network the device is
	// on (host:port, or an address alone): a DNS carrier counts them, with
	// those at private addresses, as one service, the network's own.
	System func() []string
	// RTC, if set, is the host's own WebRTC, a browser's (the Android
	// app's WebView). The stages that reach their server straight over
	// WebRTC use it, so that every packet is the browser's.
	RTC HostRTC
}

// HostRTC opens a data channel with the host's own WebRTC: with a peer
// connection of its own, whose offer it answers with answer (an SDP
// answer; the host sets its mid to its offer's), through the relays servers
// names, if not empty (RTCIceServers as JSON, used alone). Own opens it
// with the engine's: where the host's can open none, whatever the network,
// and beside it where it has found no address of the device to open one
// from, which may be that, or that there is no network. Of two the one that
// is open first is returned.
type HostRTC func(ctx context.Context, answer, servers string, own OwnRTC) (net.Conn, error)

// OwnRTC opens the same channel with the engine's own WebRTC, and why.
type OwnRTC func(ctx context.Context, why string) (net.Conn, error)

// Firsts are the beginnings written for a network, in the order they are to be tried, and
// who is told of each how it fared.
type Firsts struct {
	List  []firsts.Ready
	Fared func(name string, how FirstFared, to Address)
	// To is where the connection goes, where each of several addresses is tried with
	// them in turn.
	To Address
}

// FirstFared is how a beginning written for the network fared.
type FirstFared int

const (
	// FirstSilent: no answer came to the connection behind it, in the time it had.
	FirstSilent FirstFared = iota
	// FirstAnswered: one came, but the connection was not made.
	FirstAnswered
	// FirstMade: the connection was made.
	FirstMade
)

// Tell tells whoever is to be told.
func (f Firsts) Tell(name string, how FirstFared) {
	if f.Fared != nil {
		f.Fared(name, how, f.To)
	}
}

// CDNWays is how ways through a CDN reach it on a network, and how they and those
// straight to a server over TLS begin there.
type CDNWays struct {
	// Network names it, "" where it cannot be told.
	Network string
	// Own are the user's own addresses of the CDN that work there (clean IPs),
	// and Clean those the way's server gives for there: tried before the way's
	// own.
	Own, Clean []string
	// Names are those a decoy shows (package decoy), as they are to be tried;
	// TTL, through how many routers it goes, 0 for as many as is measured.
	Names []string
	TTL   int
	// Split is after how many bytes a first message that is cut in the stream of
	// TCP is, and Record how many bytes of one in two records of TLS the first
	// has (hellos.Settings).
	Split, Record int
	// Known is what was learned there of names and distances; nil, nothing.
	Known *decoy.Known
	// Fared, if set, is told of each name that was shown on a connection that came
	// to nothing: whether the network stopped it, or no answer came.
	Fared func(name string, stopped bool)
}

// NameFailed notes in w that name was shown on a connection the network stopped.
func (w CDNWays) NameFailed(name string) {
	w.Known.Failed(name)
	if w.Fared != nil {
		w.Fared(name, true)
	}
}

// NameSilent notes in w that name was shown on a connection no answer came on.
func (w CDNWays) NameSilent(name string) {
	if w.Fared != nil {
		w.Fared(name, false)
	}
}

// WARPWays is what an exit to WARP goes by, besides its own options, and whom it
// tells how its tunnel fares.
type WARPWays struct {
	// Lists are where the registration API is asked, the resolvers that are asked
	// through a tunnel whether it carries, and the server that fills one; those of
	// names and endpoints are for the search, which gives the exit its own.
	places.Lists
	// Forms, if set, returns the forms the first message to the API may go in straight over
	// the network.
	Forms func() places.Forms
	// Lost, if set, is told of a tunnel that was lost, having lived so long, and
	// says whether its endpoint is to be left: the exit then opens none there
	// again, and says that it is in trouble (Troubler).
	Lost func(lived time.Duration) (leave bool)
}

// WARPOf is what env's exits to WARP go by.
func (env Env) WARPOf() WARPWays {
	if env.WARP != nil {
		return env.WARP()
	}
	return WARPWays{Lists: places.Initial()}
}

// Shows is a stage that may show another name than its way's own to who reads
// its first message.
type Shows interface {
	// Shown is that name, on the way it has made; "" where its own is seen.
	Shown() string
}

// YoungFor is how long a stage's way to its server is young after it is
// made: one lost sooner did not hold.
const YoungFor = 20 * time.Second

// WayNews is what a stage tells Env.Ways of one of its ways to its server.
type WayNews struct {
	// Lost is false when the way was made or held, true when it was
	// lost.
	Lost bool
	// Held: the way has been up and answering for Env.HeldAfter.
	Held bool
	// Addr is the address the way reached; zero where the stage cannot
	// tell (through a CDN, for one).
	Addr netip.Addr
	// Lane is the way's lane (Env.Lanes).
	Lane int
	// Of a way lost: how long it lived (of one that went silent, until it
	// was last heard), what it carried, and why.
	Lived   time.Duration
	Carried uint64
	// Received is what of it came from the far end.
	Received uint64
	Err      error
	// Counted: the loss tells of the way, not of the line it went over:
	// it went silent while another way of the session answered as it
	// does, or it was broken, not only silent. A way lost while every
	// way of its session was silent may have been lost to a line that
	// stalled.
	Counted bool
	// Choked: it went silent while an answer was due on it, and another
	// connection made in its place answered: the network stopped it, not
	// the line.
	Choked bool
	// Left: the way was let go, renewed or no longer wanted, while it
	// answered. Lived and Received are told of it, and of one that held.
	Left bool
	// Shown is the name a decoy showed on it (Shows).
	Shown string
	// Told: the way was told to have held before.
	Told bool
	// Made is when the way was made (OwnWay.Made), which tells one of a
	// stage's ways from the next.
	Made time.Time
	// Count is what went and came on it, on the wire; zero where that is
	// not known.
	Count wire.Count
	// Idle, of a way that went silent, is for how long nothing had gone or come on it
	// when the first went that was not answered: where that is long, it is not known
	// after how much it was stopped, nor for what.
	Idle time.Duration
	// Short, if not nil, is how the way fared as one that was made of many short
	// connections: what else is told of it says nothing of a connection then.
	Short *ShortWay
}

// Renewal is when a stage that carries a session that can move, over a
// connection that is not over DNS, makes that connection anew: once it is
// older than a time between After[0] and After[1], or has carried between
// Bytes[0] and Bytes[1], each picked at random for each connection. The
// new connection takes the session up, and the old one is let go without
// losing anything it carried (where the server can be asked to; with
// another, nothing is renewed). A connection that carries one session for
// hours, and gigabytes of it, is one a censor may single out; one that
// lasts a while and is followed by another is what browsers make.
//
// The zero Renewal renews nothing.
type Renewal struct {
	After [2]time.Duration
	Bytes [2]uint64
}

// DefaultRenewal is the renewal the engine asks for unless told not to:
// a judgement, not a measurement.
var DefaultRenewal = Renewal{
	After: [2]time.Duration{20 * time.Minute, 40 * time.Minute},
	Bytes: [2]uint64{512 << 20, 1536 << 20},
}

// On reports whether r renews anything.
func (r Renewal) On() bool { return r.After[1] > 0 || r.Bytes[1] > 0 }

// Factory builds a stage on top of below, which is nil for carriers.
// options is the stage's JSON object from the profile.
type Factory func(ctx context.Context, env Env, below Stage, options json.RawMessage) (Stage, error)

// DecodeOptions decodes a stage's JSON options into v, rejecting unknown
// fields. The "type" field, which names the stage, is ignored. Empty
// options leave v unchanged.
func DecodeOptions(options json.RawMessage, v any) error {
	if len(bytes.TrimSpace(options)) == 0 {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(options, &fields); err != nil {
		return fmt.Errorf("%w: %v", ErrBadOptions, err)
	}
	delete(fields, "type")
	rest, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(rest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrBadOptions, err)
	}
	return nil
}

// Spec describes a stage implementation to the registry.
type Spec struct {
	Kind Kind
	Name string
	// Requires is what the stage needs from the stage below it.
	// Carriers require nothing.
	Requires Capability
	// Provides is what the stage offers to the stage above it.
	Provides Capability
	New      Factory
	// Holds, if set, names what a stage built from options has to itself
	// while it is up, such as an account that has one session at a time:
	// two stages that hold a name in common are never up together. Options
	// it cannot read hold nothing; building the stage says what is wrong
	// with them.
	Holds func(options json.RawMessage) []string
}

type specKey struct {
	kind Kind
	name string
}

// Registry maps stage names used in profiles to their Specs.
// The zero value is not usable; call NewRegistry. A Registry is safe for
// concurrent use.
type Registry struct {
	mu    sync.RWMutex
	specs map[specKey]Spec
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{specs: make(map[specKey]Spec)}
}

// Register adds spec. Registering the same kind and name twice is an error.
func (r *Registry) Register(spec Spec) error {
	if spec.Kind < KindCarrier || spec.Kind > KindExit || spec.Name == "" || spec.New == nil {
		return fmt.Errorf("%w: %s %q", ErrBadSpec, spec.Kind, spec.Name)
	}
	if spec.Kind == KindCarrier && spec.Requires != 0 {
		return fmt.Errorf("%w: carrier %q cannot require capabilities", ErrBadSpec, spec.Name)
	}
	if spec.Provides == 0 {
		return fmt.Errorf("%w: %s %q provides nothing", ErrBadSpec, spec.Kind, spec.Name)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	key := specKey{spec.Kind, spec.Name}
	if _, ok := r.specs[key]; ok {
		return fmt.Errorf("%w: %s %q", ErrDuplicate, spec.Kind, spec.Name)
	}
	r.specs[key] = spec
	return nil
}

// Lookup returns the Spec registered under kind and name.
func (r *Registry) Lookup(kind Kind, name string) (Spec, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	spec, ok := r.specs[specKey{kind, name}]
	if !ok {
		return Spec{}, fmt.Errorf("%w: %s %q", ErrUnknown, kind, name)
	}
	return spec, nil
}

// Names returns the registered names of kind, sorted.
func (r *Registry) Names(kind Kind) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var names []string
	for key := range r.specs {
		if key.kind == kind {
			names = append(names, key.name)
		}
	}
	sort.Strings(names)
	return names
}
