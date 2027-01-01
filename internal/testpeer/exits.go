// SPDX-License-Identifier: AGPL-3.0-or-later

package testpeer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
	"golang.org/x/net/dns/dnsmessage"
)

// Exits are stand-in exits for tests of what sits above the chains: an
// exit stage, "fake", of which a profile can have several by name, and
// each of which the test can break, so that it cannot be built, or
// silence, so that it is built and carries nothing. A stream through one
// that works is echoed by its far end; a stream to refused.test is
// refused there. An exit may say it holds names (transport.Spec.Holds),
// and the exits count how often two that hold a name were open together.
type Exits struct {
	mu      sync.Mutex
	broken  map[string]bool
	silent  map[string]bool
	cuts    map[string]int // how often those of a name were cut
	slow    map[string]time.Duration
	stuck   map[string]chan struct{}
	built   []string
	open    int
	dials   int
	reached []string       // where streams were dialled to
	packets []string       // where datagram sockets were opened to
	through []string       // the same, as "exit>destination"
	holding map[string]int // by the exits that are open
	clashes []string
	forward map[string]string
	six     sixAs
	ignored map[string]bool // where streams get no answer

	forwardPackets map[string]string // the same, for datagrams
	ports          map[int]string    // the exit a datagram socket of the forward is of, by its port
}

// NewExits returns a set of exits that all work.
func NewExits() *Exits {
	return &Exits{broken: map[string]bool{}, silent: map[string]bool{}, cuts: map[string]int{}, slow: map[string]time.Duration{}, stuck: map[string]chan struct{}{}, holding: map[string]int{}}
}

// Clashes returns the names two open exits held at the same time, once
// for each time it happened.
func (x *Exits) Clashes() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]string(nil), x.clashes...)
}

// Forward has the streams to dst (a host and port) through any of the
// exits reach the TCP address addr, a server of the test's, in place of
// the echo.
func (x *Exits) Forward(dst, addr string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.forward == nil {
		x.forward = map[string]string{}
	}
	x.forward[dst] = addr
}

// ForwardPackets has the datagrams to dst (a host and port) through the exits that carry
// any reach the UDP address addr, a server of the test's.
func (x *Exits) ForwardPackets(dst, addr string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.forwardPackets == nil {
		x.forwardPackets, x.ports = map[string]string{}, map[int]string{}
	}
	x.forwardPackets[dst] = addr
}

// PacketsFrom returns the name of the exit whose datagrams come from a port of this
// machine, if they are forwarded, or "".
func (x *Exits) PacketsFrom(port int) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.ports[port]
}

// sixAs is how the exits' machine is with IPv6.
type sixAs int

// IPv6 as a server may have it: as it should be, none at all, or some that leads nowhere.
const (
	WithIPv6 sixAs = iota
	WithoutIPv6
	WithSilentIPv6
)

// IPv6 has the exits' machine have IPv6 or not. Without, the far end says of a stream to an
// IPv6 address that its network is not reached; where it is silent, nothing for as long as
// the caller waits.
func (x *Exits) IPv6(as sixAs) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.six = as
}

// Ignore has the streams to dst (a host and port) get no answer.
func (x *Exits) Ignore(dst string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ignored == nil {
		x.ignored = map[string]bool{}
	}
	x.ignored[dst] = true
}

// Break makes the exit of a name impossible to build, or mends it.
func (x *Exits) Break(name string, on bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.broken[name] = on
}

// Silence makes the exit of a name carry nothing, or ends that: its dials
// are not answered for as long as the caller waits.
func (x *Exits) Silence(name string, on bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.silent[name] = on
}

// Cut makes the exits of a name that are built carry nothing any more, as a
// network that stops the connections there are; those built after it do.
func (x *Exits) Cut(name string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.cuts[name]++
}

// Slow makes every stream through the named exit take d longer to open.
func (x *Exits) Slow(name string, d time.Duration) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.slow[name] = d
}

// Stick has the exit of a name be closed only once that ends, or ends it: what
// closes one waits.
func (x *Exits) Stick(name string, on bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if over := x.stuck[name]; over != nil {
		close(over)
	}
	delete(x.stuck, name)
	if on {
		x.stuck[name] = make(chan struct{})
	}
}

// Builds returns the names of the exits built since it was last asked, in
// order, whether the build succeeded or not.
func (x *Exits) Builds() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := strings.Join(x.built, " ")
	x.built = nil
	return out
}

// Open returns how many exits are built and not closed.
func (x *Exits) Open() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.open
}

// Dials returns how many streams were asked of the exits.
func (x *Exits) Dials() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.dials
}

// Reached returns where streams were dialled to since it was last asked.
func (x *Exits) Reached() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := x.reached
	x.reached = nil
	return out
}

// Through returns where streams were dialled to, and through which exit,
// as "exit>destination", since it was last asked.
func (x *Exits) Through() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := x.through
	x.through = nil
	return out
}

// exitOptions are what a fake exit is told.
type exitOptions struct {
	Name    string   `json:"name"`
	Packets bool     `json:"packets"`
	Holds   []string `json:"holds"`
}

// Datagrams returns where datagram sockets were opened to, since it was
// last asked.
func (x *Exits) Datagrams() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	got := x.packets
	x.packets = nil
	return got
}

// Spec returns the exit to register. It runs on any carrier that carries
// streams. Its options are name, packets for whether it carries datagrams (to
// resolvers, on port 53, and where they are forwarded, alone), and holds for the
// names it holds.
func (x *Exits) Spec() transport.Spec {
	return transport.Spec{
		Kind: transport.KindExit, Name: "fake",
		Requires: transport.CapStream, Provides: transport.CapStream | transport.CapDatagram,
		New: func(_ context.Context, _ transport.Env, _ transport.Stage, raw json.RawMessage) (transport.Stage, error) {
			var options exitOptions
			if err := transport.DecodeOptions(raw, &options); err != nil {
				return nil, err
			}
			x.mu.Lock()
			defer x.mu.Unlock()
			x.built = append(x.built, options.Name)
			if x.broken[options.Name] {
				return nil, fmt.Errorf("%s is broken", options.Name)
			}
			x.open++
			for _, name := range options.Holds {
				if x.holding[name] > 0 {
					x.clashes = append(x.clashes, name)
				}
				x.holding[name]++
			}
			return &fakeExit{exits: x, name: options.Name, packets: options.Packets, holds: options.Holds, cuts: x.cuts[options.Name]}, nil
		},
		Holds: func(raw json.RawMessage) []string {
			var options exitOptions
			if transport.DecodeOptions(raw, &options) != nil {
				return nil
			}
			return options.Holds
		},
	}
}

// ExitsProfile returns a profile with a chain for each name, each a fake
// exit on the direct carrier.
func ExitsProfile(id string, names ...string) config.Profile {
	p := config.Profile{Schema: config.SchemaVersion, ID: id, Name: strings.ToUpper(id[:1]) + id[1:]}
	for _, name := range names {
		options, _ := json.Marshal(map[string]any{"type": "fake", "name": name})
		p.Chains = append(p.Chains, config.Chain{
			Exit:    config.Stage{Type: "fake", Options: options},
			Carrier: config.Stage{Type: "direct"},
		})
	}
	return p
}

type fakeExit struct {
	exits   *Exits
	name    string
	packets bool
	holds   []string
	cuts    int // of its name, when it was built
	once    sync.Once
}

func (f *fakeExit) Name() string { return "fake-" + f.name }

func (f *fakeExit) Capabilities() transport.Capability {
	if f.packets {
		return transport.CapStream | transport.CapDatagram
	}
	return transport.CapStream
}

func (f *fakeExit) Close() error {
	f.once.Do(func() {
		f.exits.mu.Lock()
		if over := f.exits.stuck[f.name]; over != nil {
			f.exits.mu.Unlock()
			<-over
			f.exits.mu.Lock()
		}
		f.exits.open--
		for _, name := range f.holds {
			f.exits.holding[name]--
		}
		f.exits.mu.Unlock()
	})
	return nil
}

func (f *fakeExit) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	f.exits.mu.Lock()
	f.exits.dials++
	silent := f.exits.silent[f.name] || f.exits.cuts[f.name] > f.cuts || f.exits.ignored[dst.String()]
	slow := f.exits.slow[f.name]
	six := WithIPv6
	if ip, ok := dst.IP(); ok && ip.Is6() && !ip.Is4In6() {
		six = f.exits.six
	}
	f.exits.reached = append(f.exits.reached, dst.String())
	f.exits.through = append(f.exits.through, f.name+">"+dst.String())
	forward, forwarded := f.exits.forward[dst.String()]
	f.exits.mu.Unlock()
	if slow > 0 {
		select {
		case <-time.After(slow):
		case <-ctx.Done():
			return nil, &transport.DialError{Code: transport.DialTimeout, Err: ctx.Err()}
		}
	}
	switch {
	case silent, six == WithSilentIPv6:
		<-ctx.Done()
		return nil, &transport.DialError{Code: transport.DialTimeout, Err: ctx.Err()}
	case six == WithoutIPv6:
		return nil, &transport.DialError{Code: transport.DialNetworkUnreachable, Told: true}
	case dst.Host() == "refused.test":
		return nil, &transport.DialError{Code: transport.DialConnectionRefused, Err: syscall.ECONNREFUSED}
	case forwarded:
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", forward)
		if err != nil {
			return nil, &transport.DialError{Code: transport.DialConnectionRefused, Err: err}
		}
		return conn, nil
	}
	near, far := net.Pipe()
	go func() {
		defer far.Close()
		if dst.Port() == 53 {
			answerDNS(far)
			return
		}
		io.Copy(far, far)
	}()
	return near, nil
}

// ExitsAddress is the address every name has, as far as the resolvers
// reached through the stand-in exits know.
var ExitsAddress = netip.MustParseAddr("192.0.2.80")

// answerDNS is a resolver on a stream: queries with two bytes of length
// before them, each answered with ExitsAddress if it asks for an IPv4
// address and with no records otherwise.
func answerDNS(conn net.Conn) {
	for {
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		query := make([]byte, int(size[0])<<8|int(size[1]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		msg, err := answerOf(query, make([]byte, 2, 514))
		if err != nil {
			return
		}
		msg[0], msg[1] = byte((len(msg)-2)>>8), byte(len(msg)-2)
		if _, err := conn.Write(msg); err != nil {
			return
		}
	}
}

// answerOf answers a query after the bytes of buf: ExitsAddress if it
// asks for an IPv4 address, no records otherwise.
func answerOf(query, buf []byte) ([]byte, error) {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(buf, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	if q.Type == dnsmessage.TypeA {
		b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: ExitsAddress.As4()})
	}
	return b.Finish()
}

func (f *fakeExit) DialPacket(_ context.Context, dst transport.Address) (net.PacketConn, error) {
	if !f.packets {
		return nil, errors.New("the stand-in exit carries no datagrams")
	}
	f.exits.mu.Lock()
	defer f.exits.mu.Unlock()
	addr, forwarded := f.exits.forwardPackets[dst.String()]
	if dst.Port() != 53 && !forwarded {
		return nil, &transport.DialError{Code: transport.DialNotAllowed, Err: errors.New("the stand-in exits carry datagrams to resolvers alone")}
	}
	f.exits.packets = append(f.exits.packets, dst.String())
	if !forwarded {
		return newResolverPackets(), nil
	}
	conn, err := net.Dial("udp", addr)
	if err != nil {
		return nil, err
	}
	f.exits.ports[conn.LocalAddr().(*net.UDPAddr).Port] = f.name
	return forwardedPackets{conn}, nil
}

// forwardedPackets is a datagram socket to a server of the test's.
type forwardedPackets struct{ net.Conn }

func (c forwardedPackets) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}

func (c forwardedPackets) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }

// resolverPackets is a datagram socket to a resolver that answers as
// answerDNS does, a packet for each query.
type resolverPackets struct {
	answers chan []byte
	done    chan struct{}
	once    sync.Once

	mu       sync.Mutex
	deadline time.Time
	changed  chan struct{}
}

func newResolverPackets() *resolverPackets {
	return &resolverPackets{answers: make(chan []byte, 16), done: make(chan struct{}), changed: make(chan struct{})}
}

func (r *resolverPackets) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-r.done:
		return 0, net.ErrClosed
	default:
	}
	answer, err := answerOf(b, nil)
	if err != nil {
		return len(b), nil // not a query: nothing comes back
	}
	select {
	case r.answers <- answer:
	default:
	}
	return len(b), nil
}

func (r *resolverPackets) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		r.mu.Lock()
		deadline, changed := r.deadline, r.changed
		r.mu.Unlock()
		var expired <-chan time.Time
		if !deadline.IsZero() {
			timer := time.NewTimer(time.Until(deadline))
			defer timer.Stop()
			expired = timer.C
		}
		select {
		case answer := <-r.answers:
			return copy(b, answer), &net.UDPAddr{}, nil
		case <-r.done:
			return 0, nil, net.ErrClosed
		case <-expired:
			return 0, nil, os.ErrDeadlineExceeded
		case <-changed:
		}
	}
}

func (r *resolverPackets) SetReadDeadline(t time.Time) error {
	r.mu.Lock()
	r.deadline = t
	close(r.changed)
	r.changed = make(chan struct{})
	r.mu.Unlock()
	return nil
}

func (r *resolverPackets) SetDeadline(t time.Time) error    { return r.SetReadDeadline(t) }
func (r *resolverPackets) SetWriteDeadline(time.Time) error { return nil }
func (r *resolverPackets) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (r *resolverPackets) Close() error {
	r.once.Do(func() { close(r.done) })
	return nil
}
