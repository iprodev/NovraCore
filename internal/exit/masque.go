// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/netstack"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
)

// WarpMASQUEName and WarpMASQUEH2Name are the names of the MASQUE exits in
// profiles: the tunnel over HTTP/3, and the same tunnel over HTTP/2.
const (
	WarpMASQUEName   = "warp-masque"
	WarpMASQUEH2Name = "warp-masque-h2"
)

// WarpMASQUESpec registers the MASQUE exit: IP packets to a Cloudflare WARP
// endpoint as HTTP datagrams beside one HTTP/3 request, the way WARP's
// newer clients tunnel. Like the WireGuard exit it needs only datagrams to
// the endpoint from the stage below, and a network stack in user space
// turns the packets back into streams and datagrams.
//
// docs/protocols/warp.md has what is known of the protocol.
var WarpMASQUESpec = transport.Spec{
	Kind:     transport.KindExit,
	Name:     WarpMASQUEName,
	Requires: transport.CapDatagram,
	Provides: transport.CapStream | transport.CapDatagram,
	New: func(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
		return newMASQUE(ctx, env, below, raw, WarpMASQUEName)
	},
	Holds: warpHolds,
}

// WarpMASQUEH2Spec registers the MASQUE exit over HTTP/2: the same tunnel
// to the same endpoints with the same key, on a stream instead of
// datagrams, the packets as capsules in the bodies of one CONNECT request
// and its answer. It is what WARP's clients fall back to where QUIC does
// not get through, and it needs only a stream to the endpoint from the
// stage below.
//
// A tunnel on a stream is slower and takes loss badly; this exit is for
// where the others do not connect. What its first message shows is a browser's
// connection to whatever name the sni option says: the endpoint is known by its
// key, and takes any.
var WarpMASQUEH2Spec = transport.Spec{
	Kind:     transport.KindExit,
	Name:     WarpMASQUEH2Name,
	Requires: transport.CapStream,
	Provides: transport.CapStream | transport.CapDatagram,
	New: func(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
		return newMASQUE(ctx, env, below, raw, WarpMASQUEH2Name)
	},
	Holds: warpHolds,
}

const (
	// masqueOpenTimeout bounds one attempt to open a tunnel, and
	// masqueAttempts how many are made at first when the endpoint cuts
	// one short for no reason of this end's.
	masqueOpenTimeout = 20 * time.Second
	masqueAttempts    = 3
	// A lost tunnel is opened again after masqueRetry, and after twice
	// as long each time that fails, up to masqueRetryMax.
	masqueRetry    = time.Second
	masqueRetryMax = 30 * time.Second
	// masqueOthers is how many connections are made in a row to an endpoint over
	// HTTP/2 that answers as something else than an endpoint of WARP's: at one
	// address there are many machines, and about one connection in five comes to
	// one that is none.
	masqueOthers = 4
	// masquePortLeast is how long the tunnel over HTTP/3 uses one of the device's
	// ports at the least, but one on which nothing comes any more: the endpoint
	// has to follow it from one to the next, and may not do so too often.
	masquePortLeast = 2 * time.Second
	// Warm asks a resolver inside the tunnel, each time the next, a question
	// every masqueProbeInterval, and gives up after masqueProbeTimeout.
	masqueProbeInterval = 700 * time.Millisecond
	masqueProbeTimeout  = 10 * time.Second
)

// masquePins are the keys WARP's MASQUE endpoints are known to present, by
// the SHA-256 of their SubjectPublicKeyInfo.
var masquePins = []string{
	"eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555",
	"2a38b69b256696c09a11fbf1474fe3902363633ab00dd9c297b2de649b72d72e",
	"3fbb1d7452d32b3881eb4b5d48421445b6b9d8f5225959f033532d502637b040",
}

// MASQUEPins returns the keys a MASQUE endpoint may present: the ones built
// in, and those of a link's pins option.
func MASQUEPins(more []string) ([]masque.Pin, error) {
	var pins []masque.Pin
	for _, p := range append(append([]string(nil), masquePins...), more...) {
		b, err := hex.DecodeString(p)
		if err != nil || len(b) != len(masque.Pin{}) {
			return nil, errors.New("want SHA-256 hashes in hex")
		}
		pins = append(pins, masque.Pin(b))
	}
	return pins, nil
}

type masqueOptions struct {
	// PrivateKey is the device's MASQUE key: ECDSA P-256, PKCS #8, in
	// base64.
	PrivateKey string `json:"private_key"`
	// Endpoint is the MASQUE endpoint's host:port.
	Endpoint string `json:"endpoint"`
	// Addresses are this device's addresses inside the tunnel.
	Addresses []string `json:"addresses"`
	// SNI is the server name sent in the handshake (default: the one
	// WARP's client sends); NoSNI sends none, for where the name is what
	// a censor filters by.
	SNI   string `json:"sni"`
	NoSNI bool   `json:"no_sni"`
	// ECH, if given, is an ECHConfigList in base64 to make the handshake
	// with (Encrypted ClientHello). Whether WARP's endpoints take it is
	// not known.
	ECH string `json:"ech"`
	// Pins are keys the endpoint may present besides the ones built in,
	// each the SHA-256 of a SubjectPublicKeyInfo in hex. Registration
	// gives the key of the endpoints of the day.
	Pins []string `json:"pins"`
	// DNS are the resolvers used inside the tunnel (default
	// Cloudflare's). Those given are asked whether the tunnel carries, too;
	// without any, those of WARP's lists (places.Lists.Resolvers).
	DNS []string `json:"dns"`
	// Device, if given, is the WARP device the key belongs to: when the
	// endpoint does not know the key because the device is on
	// WireGuard, the exit asks the API to enrol the key.
	Device *deviceOptions `json:"device"`
	// Fragment, for the tunnel over HTTP/2, says how its TLS ClientHello
	// is cut into pieces (tlsfrag): {"size": [least, most], "delay_ms":
	// [least, most]}. Without it, or with false, it goes whole.
	Fragment json.RawMessage `json:"fragment"`
	// Connections, for the tunnel over HTTP/2, is how many TCP
	// connections it spreads its packets over, the packets of a flow all
	// in one (1 to 8; 0 is 1). Those after the first are opened once the
	// first carries traffic. Experimental: an endpoint may keep one
	// session for a key, and then the tunnel stays on one.
	Connections int `json:"connections"`
	// Noise, for the tunnel over HTTP/3, is datagrams sent to the
	// endpoint before QUIC's first packet, shaped as WireGuard's noise
	// is (warp.Noise), so that a censor that judges a flow by its first
	// datagram does not see QUIC first. Without it the flow begins as a call
	// does (warp.CallNoise); over a tunnel none is sent.
	Noise *noiseOptions `json:"noise"`
}

// MASQUEFragment returns how the "fragment" option of the tunnel over
// HTTP/2 cuts its ClientHello, or nil for not at all.
func MASQUEFragment(raw json.RawMessage) (*tlsfrag.Fragment, error) { return tlsfrag.Parse(raw, nil) }

// masqueTunnel is an open tunnel, over either HTTP.
type masqueTunnel interface {
	Send(packet []byte) error
	Receive(ctx context.Context) ([]byte, error)
	Close() error
}

// warpMASQUE is the MASQUE exit stage.
type warpMASQUE struct {
	// name is the exit's name in profiles. dial makes one attempt at a
	// tunnel over the HTTP that goes with the name, on a path to the
	// endpoint from the stage below, and transient tells whether an
	// attempt that failed says nothing about the next.
	name      string
	dial      func(ctx context.Context) (masqueTunnel, error)
	transient func(error) bool
	// connections is how many tunnels the packets are spread over, and
	// single is set once the endpoint was seen to keep one.
	connections int
	single      atomic.Bool
	endpoint    transport.Address
	config      masque.Config
	addresses   []netip.Addr
	log         *slog.Logger

	net *netstack.Stack

	// device is the WARP device the key belongs to, if the link says.
	device *warpDevice
	// filler fills the first tunnel, if asked to; leave says of one that was
	// lost whether the endpoint is left (transport.WARPWays.Lost), which
	// trouble tells the engine.
	*filler
	leave   func(lived time.Duration) bool
	trouble chan struct{}
	// goesOn is of the tunnel over HTTP/3, straight over the network: else nil.
	*goesOn
	up time.Time // since when it was looked after

	ctx    context.Context // done when the stage is closed
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	tunnel masqueTunnel  // nil while there is none
	opened time.Time     // when it was
	last   time.Duration // how long the one before it was open
	// learned are the endpoints' keys the API named that were not known
	// before: the engine keeps them for the profile (LearnedPins).
	learned []masque.Pin
}

// LearnedPins returns the keys of WARP's MASQUE endpoints, in hex, that
// the API named while this exit opened its tunnel and that were not known
// before, so that they may be kept: an endpoint presenting one of them
// is then known without asking the API.
func (m *warpMASQUE) LearnedPins() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.learned))
	for i, p := range m.learned {
		out[i] = hex.EncodeToString(p[:])
	}
	return out
}

// learn takes a key the API named for the endpoints, if it is new.
func (m *warpMASQUE) learn(pin []byte) bool {
	if len(pin) != len(masque.Pin{}) {
		return false
	}
	p := masque.Pin(pin)
	if slices.Contains(m.config.Pins, p) {
		return false
	}
	m.config.Pins = append(m.config.Pins, p)
	m.mu.Lock()
	m.learned = append(m.learned, p)
	m.mu.Unlock()
	return true
}

func newMASQUE(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage, name string) (transport.Stage, error) {
	m := &warpMASQUE{name: name}
	var way *path           // over HTTP/3
	var overUDP *warp.Noise // there, what the flow begins with
	var opts masqueOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	if name == WarpMASQUEH2Name {
		dialer, ok := below.(transport.StreamDialer)
		if !ok || !below.Capabilities().Has(transport.CapStream) {
			return nil, fmt.Errorf("exit %s: stage below (%T) carries no streams", name, below)
		}
		m.transient = masque.TransientH2
		if opts.Connections < 0 || opts.Connections > maxConnections {
			return nil, fmt.Errorf("%w: exit %s: connections: want 1 to %d", transport.ErrBadOptions, name, maxConnections)
		}
		m.connections = opts.Connections
		if opts.Noise != nil {
			return nil, fmt.Errorf("%w: exit %s: noise: only the tunnel over HTTP/3 sends datagrams of its own to go before", transport.ErrBadOptions, name)
		}
		fragment, err := MASQUEFragment(opts.Fragment)
		if err != nil {
			return nil, fmt.Errorf("%w: exit %s: fragment: %v", transport.ErrBadOptions, name, err)
		}
		m.dial = func(ctx context.Context) (masqueTunnel, error) {
			stream, err := dialer.DialStream(ctx, m.endpoint)
			if err != nil {
				return nil, err
			}
			if fragment != nil {
				if tcp, ok := stream.(*net.TCPConn); ok {
					tcp.SetNoDelay(true) // each piece its own segment
				}
				stream = tlsfrag.Client(stream, *fragment)
			}
			t, err := masque.OpenH2(ctx, phase.Answering(ctx, stream), m.config)
			if err != nil {
				return nil, err
			}
			return t, nil
		}
	} else {
		if _, ok := below.(transport.PacketDialer); !ok || !below.Capabilities().Has(transport.CapDatagram) {
			return nil, fmt.Errorf("exit %s: stage below (%T) carries no datagrams", name, below)
		}
		m.transient = masque.Transient
		if opts.Connections > 1 {
			return nil, fmt.Errorf("%w: exit %s: connections: only the tunnel over HTTP/2 spreads over several", transport.ErrBadOptions, name)
		}
		noise, err := noiseOf(opts.Noise, below.Name())
		if err != nil {
			return nil, fmt.Errorf("%w: exit %s: noise: %v", transport.ErrBadOptions, name, err)
		}
		m.dial = func(ctx context.Context) (masqueTunnel, error) {
			link, err := way.dial(ctx)
			if err != nil {
				return nil, err
			}
			if err := way.before().Send(ctx, func(b []byte) error { _, err := link.WriteTo(b, nil); return err }); err != nil {
				link.Close()
				return nil, err
			}
			t, err := masque.Open(ctx, link, m.config)
			if err != nil {
				return nil, err
			}
			return t, nil
		}
		if len(opts.Fragment) > 0 {
			return nil, fmt.Errorf("%w: exit %s: fragment: only the tunnel over HTTP/2 has a ClientHello of its own to cut", transport.ErrBadOptions, name)
		}
		overUDP = &noise
	}
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: exit %s: %s", transport.ErrBadOptions, name, fmt.Sprintf(format, args...))
	}

	der, err := base64.StdEncoding.DecodeString(opts.PrivateKey)
	if err != nil {
		return nil, bad("private_key: not base64")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	key, isECDSA := parsed.(*ecdsa.PrivateKey)
	if err != nil || !isECDSA || key.Curve != elliptic.P256() {
		return nil, bad("private_key: want an ECDSA P-256 key in PKCS #8")
	}
	endpoint, err := transport.ParseAddress(opts.Endpoint)
	if err != nil {
		return nil, bad("endpoint: %v", err)
	}
	addresses, err := parseIPs(opts.Addresses)
	if err != nil || len(addresses) == 0 {
		return nil, bad("addresses: want at least one IP address")
	}
	dns := opts.DNS
	if len(dns) == 0 {
		dns = defaultWireGuardDNS
	}
	resolvers, err := parseIPs(dns)
	if err != nil {
		return nil, bad("dns: %v", err)
	}
	pins, err := MASQUEPins(opts.Pins)
	if err != nil {
		return nil, bad("pins: %v", err)
	}

	lists := env.WARPOf()
	account, err := newWarpDevice(name, opts.Device, below, env)
	if err != nil {
		return nil, err
	}

	log := env.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	log = log.With("component", name)
	stack, err := netstack.New(addresses, resolvers, masque.MTU)
	if err != nil {
		return nil, fmt.Errorf("exit %s: %w", name, err)
	}
	m.endpoint, m.addresses = endpoint, addresses
	m.log, m.net, m.device = log, stack, account
	m.leave, m.trouble = lists.Lost, make(chan struct{}, 1)
	if len(opts.DNS) == 0 {
		resolvers = nil
	}
	m.filler = newFiller(env, below, stack, resolvers, lists.Lists, log)
	m.filler.lost = func() bool { return m.current() == nil }
	if overUDP != nil {
		way = newPath(ctx, env, below, endpoint, *overUDP)
		way.least = masquePortLeast
		if way.straight {
			m.goesOn = newGoesOn(way, stack, m.asker, m.rtt, log)
			m.anew = m.another
			m.filling = func() bool { p, ok := m.filler.Proof(); return ok && p.Came < p.Asked }
		}
	}
	var ech []byte
	if opts.ECH != "" {
		if ech, err = base64.StdEncoding.DecodeString(opts.ECH); err != nil || len(ech) < 4 {
			return nil, bad("ech: want an ECHConfigList in base64")
		}
	}
	m.config = masque.Config{Key: key, ServerName: opts.SNI, NoServerName: opts.NoSNI, ECH: ech, Pins: pins, Assigned: m.assigned, Logger: log}
	m.ctx, m.cancel = context.WithCancel(context.Background())

	// The first tunnel is opened here, so that one that cannot be opened
	// is reported when the stage is set up.
	first, err := m.openFirst(ctx)
	if err != nil {
		m.cancel()
		stack.Close()
		return nil, fmt.Errorf("exit %s: %s: %w", name, endpoint, err)
	}
	m.tunnel, m.opened = m.spreading(first), time.Now()
	m.wg.Add(2)
	go m.outbound()
	go m.inbound()
	return m, nil
}

// spreading returns the tunnel to use for one that was opened: itself, or,
// when the options ask for several connections, the first of several,
// whose others are opened meanwhile.
func (m *warpMASQUE) spreading(first masqueTunnel) masqueTunnel {
	if m.connections <= 1 || m.single.Load() {
		return first
	}
	s := newSeveral(first, m.log)
	m.wg.Add(1)
	go m.spread(s, m.connections)
	return s
}

// open makes one attempt to open a tunnel: a path to the endpoint from the
// stage below, and the tunnel on it. Where a connection over HTTP/2 came to a
// machine that is no endpoint, another is made at once, up to masqueOthers.
func (m *warpMASQUE) open(ctx context.Context) (masqueTunnel, error) {
	for tried := 1; ; tried++ {
		octx, cancel := context.WithTimeout(ctx, masqueOpenTimeout)
		t, err := m.dial(octx)
		cancel()
		if err == nil || m.name != WarpMASQUEH2Name || tried == masqueOthers || !masque.Elsewhere(err) || ctx.Err() != nil {
			return t, err
		}
		m.log.Debug("the connection came to a machine that is no endpoint of WARP's; making another", "endpoint", m.endpoint, "err", err)
	}
}

// turnedDown reports whether the endpoint answered an attempt to open a
// tunnel with something else than a tunnel. An endpoint that does not know
// the device's key is one such: WARP's end the handshake with an alert, and
// a server may as well answer the request with a status. They are not told
// apart from the other ways an endpoint has of saying no, because what
// there is to do about it is the same and does no harm: have the API enrol
// the key, which also names the key of the endpoints of the day, and try
// once more. An endpoint that does not answer is not one of them, neither
// is a path that does not lead to it, and neither is a stream that ends
// under a tunnel over HTTP/2: anything on the way can end a stream.
func turnedDown(err error) bool {
	var status masque.StatusError
	return errors.Is(err, masque.ErrDenied) || errors.Is(err, masque.ErrUntrusted) ||
		errors.As(err, &status) || masque.FromEndpoint(err)
}

// enrol asks the API to make this exit's key the device's key. Cloudflare
// knows a device by one key at a time, so this is what it takes after the
// device was used over WireGuard, and it is why WireGuard needs the same
// done the other way afterwards.
//
// The API is known to refuse a key as invalid at times, and its clients to
// make a new one when it does. Should it refuse the link's, a new key is
// enrolled and used for as long as this exit lives; the link still holds
// the old one, so the next start goes the same way.
func (m *warpMASQUE) enrol(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, m.device.patience)
	defer cancel()
	enrolled, err := m.device.api.EnrollMASQUE(ctx, m.device.id, m.device.token, m.config.Key)
	if errors.Is(err, warp.ErrBadKey) {
		m.log.Warn("the API does not take the link's MASQUE key again; enrolling a new one for this run", "err", err)
		if enrolled, err = m.device.api.EnrollMASQUE(ctx, m.device.id, m.device.token, nil); err == nil {
			var parsed any
			if parsed, err = x509.ParsePKCS8PrivateKey(enrolled.PrivateKey); err == nil {
				m.config.Key = parsed.(*ecdsa.PrivateKey)
			}
		}
	}
	if err != nil {
		return err
	}
	// The API names the key of the endpoints of the day with the answer.
	m.learn(enrolled.EndpointPin)
	return nil
}

// askPin asks the API, changing nothing, which key the endpoints present
// to the device, for an endpoint that presented one not known; it reports
// whether the API named one that was not known, which is then taken.
func (m *warpMASQUE) askPin(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, m.device.patience)
	defer cancel()
	pin, err := m.device.api.EndpointPin(ctx, m.device.id, m.device.token)
	if err != nil {
		m.log.Info("the API could not be asked which key the endpoint presents", "err", err)
		return false
	}
	if !m.learn(pin) {
		return false
	}
	m.log.Info("the endpoint presents a key not known before, which the API names as WARP's: trying again with it", "key", hex.EncodeToString(pin))
	return true
}

// openFirst opens the first tunnel. It tries again when the endpoint cut
// the attempt short without a verdict on it. When the endpoint turned the
// device down and the link names the device, the API is asked once to
// enrol this exit's key, and the tunnel is tried again.
func (m *warpMASQUE) openFirst(ctx context.Context) (masqueTunnel, error) {
	enrolled, asked := false, false
	for attempt := 1; ; attempt++ {
		t, err := m.open(ctx)
		if err == nil {
			return t, nil
		}
		if attempt < masqueAttempts && m.transient(err) {
			m.log.Debug("the endpoint cut the attempt short; trying again", "endpoint", m.endpoint, "err", err)
			select {
			case <-time.After(masqueRetry):
				continue
			case <-ctx.Done():
				return nil, err
			}
		}
		if m.device == nil || enrolled || !turnedDown(err) || ctx.Err() != nil {
			return nil, err
		}
		phase.Mark(ctx, phase.Device)
		// A key not known may be one WARP's endpoints have come to
		// present: the API is asked which, before the device is moved.
		if !asked && errors.Is(err, masque.ErrUntrusted) {
			asked = true
			if m.askPin(ctx) {
				attempt = 0
				continue
			}
		}
		m.log.Info("the endpoint turned the device down; moving the device to MASQUE", "err", err)
		if failed := m.enrol(ctx); failed != nil {
			return nil, fmt.Errorf("%w; moving the device to MASQUE failed: %v", err, failed)
		}
		enrolled, attempt = true, 0
	}
}

// assigned is told the addresses the endpoint assigns. The stage uses the
// ones it was given, which came from registration; an endpoint that says
// otherwise is worth a line.
func (m *warpMASQUE) assigned(prefixes []netip.Prefix) {
	for _, p := range prefixes {
		for _, a := range m.addresses {
			if p.Addr() == a {
				m.log.Debug("the endpoint assigned addresses", "assigned", prefixes)
				return
			}
		}
	}
	m.log.Warn("the endpoint assigned addresses this device does not use", "assigned", prefixes, "used", m.addresses)
}

// current returns the open tunnel, or nil.
func (m *warpMASQUE) current() masqueTunnel {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tunnel
}

// outbound sends the packets of the network stack into the tunnel. While
// there is no tunnel they are lost, like any packet; what was sending them
// sends again.
func (m *warpMASQUE) outbound() {
	defer m.wg.Done()
	packet := make([]byte, masque.MTU)
	for {
		n, err := m.net.ReadPacket(packet)
		if err != nil {
			return // the stage is closed
		}
		if t := m.current(); t != nil {
			t.Send(packet[:n])
		}
	}
}

// inbound hands the packets of the tunnel to the network stack, and opens
// the tunnel again whenever it is lost, until the stage is closed.
func (m *warpMASQUE) inbound() {
	defer m.wg.Done()
	retry := masqueRetry
	for {
		t := m.current()
		if t == nil {
			select {
			case <-time.After(retry):
			case <-m.ctx.Done():
				return
			}
			next, err := m.open(m.ctx)
			if err != nil {
				m.log.Debug("the tunnel was not opened again", "endpoint", m.endpoint, "err", err)
				retry = min(2*retry, masqueRetryMax)
				continue
			}
			m.mu.Lock()
			if m.ctx.Err() != nil {
				m.mu.Unlock()
				next.Close()
				return
			}
			m.tunnel, m.opened = m.spreading(next), time.Now()
			m.mu.Unlock()
			retry = masqueRetry
			m.log.Info("tunnel open again", "endpoint", m.endpoint)
			continue
		}
		packet, err := t.Receive(m.ctx)
		if err != nil {
			if m.ctx.Err() != nil {
				return
			}
			lived, was := m.lose(t, nil)
			if was {
				m.log.Info("tunnel lost", "endpoint", m.endpoint, "lived", lived.Round(time.Second).String(), "err", err)
			}
			if m.leave != nil && m.leave(lived) {
				// What is dialled through it fails now, not once it is
				// waited for in vain.
				m.net.Close()
				m.trouble <- struct{}{}
				return
			}
			continue
		}
		m.net.WritePacket(packet)
	}
}

// lose takes t, which was lost, out of use, and puts next in its place if there is one. It
// returns how long t was open; false if another was in its place already.
func (m *warpMASQUE) lose(t, next masqueTunnel) (lived time.Duration, was bool) {
	defer t.Close()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tunnel != t {
		return m.last, false
	}
	m.last = time.Since(m.opened)
	m.tunnel, m.opened = next, time.Now()
	return m.last, true
}

// another opens a tunnel in the place of the one over HTTP/3 from which nothing comes any
// more, which is kept until then: where it is the network that is gone, that may be back
// first. It reports whether it did. That one is lost then, as inbound sees (goesOn.anew).
func (m *warpMASQUE) another(ctx context.Context) bool {
	t := m.current()
	if t == nil {
		return false // inbound opens one
	}
	hop := m.path.hopper()
	next, err := m.open(ctx)
	if err != nil {
		m.path.back(hop)
		return false
	}
	if ctx.Err() != nil {
		next.Close()
		m.path.back(hop)
		return false
	}
	lived, was := m.lose(t, next)
	if !was {
		next.Close()
		return false
	}
	m.log.Info("nothing came out of the tunnel from any port, and another is open in its place", "endpoint", m.endpoint, "lived", lived.Round(time.Second).String())
	return true
}

// rtt is how long the endpoint takes to answer.
func (m *warpMASQUE) rtt() time.Duration {
	if t, ok := m.current().(*masque.Tunnel); ok {
		return t.RTT()
	}
	return 0
}

// Moving implements transport.Mover.
func (m *warpMASQUE) Moving() bool { return m.goesOn != nil && m.goesOn.Moving() }

// Trouble implements transport.Troubler: the endpoint was left.
func (m *warpMASQUE) Trouble() <-chan struct{} { return m.trouble }

// Warm asks a resolver inside the tunnel a question, each time the next of them,
// and waits for an answer, any answer. An endpoint can accept a tunnel and then
// carry nothing through it; this is where that shows. A tunnel that is filled
// shows it by that.
func (m *warpMASQUE) Warm(ctx context.Context) error {
	if m.goesOn != nil {
		m.up = time.Now()
		go m.goesOn.run(m.ctx)
	}
	if m.on {
		m.filler.begin(m.ctx)
		return nil
	}
	if len(m.resolvers) == 0 {
		return nil // none the device has an address to reach
	}
	ask := m.asker()
	defer ask.close()
	ctx, cancel := context.WithTimeout(ctx, masqueProbeTimeout)
	defer cancel()
	if ask.untilAnswered(ctx) != nil {
		return nil
	}
	return fmt.Errorf("exit %s: %s accepted the tunnel, but nothing came back through it: no resolver inside it answered in %s",
		m.name, m.endpoint, masqueProbeTimeout)
}

func (m *warpMASQUE) Name() string { return m.name }

func (m *warpMASQUE) Capabilities() transport.Capability {
	return transport.CapStream | transport.CapDatagram
}

// Close ends the tunnel and everything dialled through it.
func (m *warpMASQUE) Close() error {
	m.cancel()
	m.net.Close()
	m.mu.Lock()
	t := m.tunnel
	m.tunnel = nil
	m.mu.Unlock()
	if t != nil {
		t.Close()
	}
	m.wg.Wait()
	if !m.up.IsZero() {
		m.log.Info("a tunnel to WARP is over", append([]any{"form", "HTTP/3", "lived", time.Since(m.up).Round(time.Second).String()}, m.told()...)...)
	}
	return nil
}

// DialStream connects to dst over TCP from inside the tunnel. A name is
// looked up inside the tunnel too.
func (m *warpMASQUE) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	return m.net.DialContext(ctx, "tcp", dst.String())
}

// DialPacket opens a UDP socket inside the tunnel, connected to dst.
func (m *warpMASQUE) DialPacket(ctx context.Context, dst transport.Address) (net.PacketConn, error) {
	conn, err := m.net.DialContext(ctx, "udp", dst.String())
	if err != nil {
		return nil, err
	}
	return transport.ConnectedPacketConn(conn), nil
}
