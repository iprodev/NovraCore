// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/dnswire"
	"golang.org/x/net/dns/dnsmessage"
)

const itsZone = "t.lab.test"

var itsNames = []string{"a.example", "b.example"}

// between is the network on the way to an address: what goes over UDP and TCP to at is
// taken on to the server, or is dropped, refused, answered by another, late or lost.
type between struct {
	t       *testing.T
	at      netip.AddrPort
	to      netip.AddrPort
	udp     *net.UDPConn
	tcp     net.Listener
	noUDP   atomic.Bool // UDP is dropped, both ways
	noTCP   atomic.Bool
	another atomic.Bool // a resolver of the operator's answers over UDP: no such name
	delay   time.Duration
	loss    atomic.Int64 // of a hundred
	late    atomic.Int64 // of a hundred answers, that come half a tenth of a second later
	apart   atomic.Bool  // a third of the sockets go another way, as much longer
	most    atomic.Int64 // so many packets from one port, and no more go through; 0: any
	again   atomic.Int64 // questions asked before
	ports   atomic.Int64 // ports asked from
	asked   atomic.Int64 // over UDP
	stream  atomic.Int64 // connections over TCP
	mu      sync.Mutex
	conns   []net.Conn
	names   map[string]int // zones asked under
	before  map[string]bool
}

func newBetween(t *testing.T, to netip.AddrPort, delay time.Duration) *between {
	t.Helper()
	b := &between{t: t, to: to, delay: delay, names: map[string]int{}, before: map[string]bool{}}
	for range 20 {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		b.at = netip.MustParseAddrPort(tcp.Addr().String())
		if b.udp, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(b.at)); err == nil {
			b.tcp = tcp
			break
		}
		tcp.Close()
	}
	if b.tcp == nil {
		t.Fatal("no port free for both UDP and TCP")
	}
	t.Cleanup(func() { b.udp.Close(); b.tcp.Close(); b.cut() })
	go b.serveUDP()
	go b.serveTCP()
	return b
}

func (b *between) lost() bool { return rand.Int64N(100) < b.loss.Load() }

func (b *between) serveUDP() {
	var mu sync.Mutex
	out, had := map[netip.AddrPort]*net.UDPConn{}, map[netip.AddrPort]int64{}
	defer func() {
		mu.Lock()
		for _, c := range out {
			c.Close()
		}
		mu.Unlock()
	}()
	buf := make([]byte, 4096)
	for {
		n, from, err := b.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		b.asked.Add(1)
		msg := slices.Clone(buf[:n])
		if q, err := parseQuestion(msg); err == nil {
			b.mu.Lock()
			for _, z := range append([]string{itsZone}, itsNames...) {
				if len(q.name) > len(z)+2 && q.name[len(q.name)-len(z)-1:] == z+"." {
					b.names[z]++
					if what := q.name[:len(q.name)-len(z)-1]; b.before[what] {
						b.again.Add(1)
					} else {
						b.before[what] = true
					}
				}
			}
			b.mu.Unlock()
		}
		if b.another.Load() {
			var p dnsmessage.Parser
			h, _ := p.Start(msg)
			q, _ := p.Question()
			resp, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, RCode: dnsmessage.RCodeNameError}, Questions: []dnsmessage.Question{q}}).Pack()
			b.udp.WriteToUDPAddrPort(resp, from)
			continue
		}
		if had[from]++; had[from] == 1 {
			b.ports.Add(1)
		}
		if most := b.most.Load(); b.noUDP.Load() || b.lost() || most > 0 && had[from] > most {
			continue
		}
		mu.Lock()
		c := out[from]
		if c == nil {
			c, err = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(b.to))
			if err != nil {
				mu.Unlock()
				continue
			}
			out[from] = c
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if b.noUDP.Load() || b.lost() {
						continue
					}
					resp, delay := slices.Clone(buf[:n]), b.delay
					if rand.Int64N(100) < b.late.Load() || b.apart.Load() && from.Port()%3 == 0 {
						delay += 50 * time.Millisecond
					}
					time.AfterFunc(delay, func() { b.udp.WriteToUDPAddrPort(resp, from) })
				}
			}()
		}
		mu.Unlock()
		time.AfterFunc(b.delay, func() { c.Write(msg) })
	}
}

func (b *between) serveTCP() {
	for {
		c, err := b.tcp.Accept()
		if err != nil {
			return
		}
		b.stream.Add(1)
		b.mu.Lock()
		b.conns = append(b.conns, c)
		b.mu.Unlock()
		if b.noTCP.Load() {
			continue // taken by the system, but nothing comes of it
		}
		go func() {
			defer c.Close()
			up, err := net.Dial("tcp", b.to.String())
			if err != nil {
				return
			}
			defer up.Close()
			copyLate := func(to, from net.Conn) {
				buf := make([]byte, 16<<10)
				for {
					n, err := from.Read(buf)
					if err != nil {
						to.Close()
						return
					}
					if b.noTCP.Load() {
						continue
					}
					time.Sleep(b.delay)
					if _, err := to.Write(buf[:n]); err != nil {
						return
					}
				}
			}
			go copyLate(up, c)
			copyLate(c, up)
		}()
	}
}

// cut ends the connections there are.
func (b *between) cut() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		c.Close()
	}
	b.conns = nil
}

func (b *between) under(zone string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.names[zone]
}

// itsLab is a tunnel's server on the machine, a client of it over a DNS carrier, and the
// networks between: to the server itself, and to a resolver that asks it.
type itsLab struct {
	t        *testing.T
	srv      *dnswire.Server
	itself   *between
	resolver *between
	d        *DNS
	client   *dnswire.ClientConn
	peer     net.Addr
	got      atomic.Int64
	last     atomic.Int64
	gap      atomic.Int64 // the longest time between two packets, in ns
	feeding  atomic.Bool
}

// newItsLab starts it; before is called with the networks and the carrier before anything
// goes.
func newItsLab(t *testing.T, before func(l *itsLab)) *itsLab {
	t.Helper()
	l := &itsLab{t: t}
	var udp *net.UDPConn
	var tcp net.Listener
	for range 20 {
		var err error
		if tcp, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if udp, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(tcp.Addr().String()))); err == nil {
			break
		}
		tcp.Close()
	}
	zone, _ := dnswire.ParseZone(itsZone)
	others := dnswire.OtherZones(itsNames, zone)
	srv, err := dnswire.NewServer(udp, dnswire.ServerConfig{Zone: zone, Profile: dnswire.Native, Listener: tcp, Others: func() []dnswire.Zone { return others }})
	if err != nil {
		t.Fatal(err)
	}
	l.srv = srv
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() { srv.Serve(ctx); close(served) }()
	t.Cleanup(func() { cancel(); <-served })
	at := netip.MustParseAddrPort(tcp.Addr().String())
	l.itself, l.resolver = newBetween(t, at, 20*time.Millisecond), newBetween(t, at, 40*time.Millisecond)
	l.d, err = NewDNS([]string{l.resolver.at.String()})
	if err != nil {
		t.Fatal(err)
	}
	l.d.cfg.itself = ItselfConfig{Addr: l.itself.at, Names: itsNames}
	if testing.Verbose() {
		l.d.cfg.log = slog.New(slog.NewTextHandler(testWriter{t}, nil))
	}
	if before != nil {
		before(l)
	}
	l.open()
	go func() {
		// The far end of the tunnel: it says what it is sent, and sends while it is to.
		s, buf := srv.Sessions(), make([]byte, 4096)
		for {
			n, a, err := s.ReadFrom(buf)
			if err != nil {
				return
			}
			s.WriteTo(append([]byte("re:"), buf[:n]...), a)
		}
	}()
	return l
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(b []byte) (int, error) { w.t.Logf("%s", b); return len(b), nil }

func (l *itsLab) open() {
	link, err := l.d.OpenLink(context.Background())
	if err != nil {
		l.t.Fatal(err)
	}
	zone, _ := dnswire.ParseZone(itsZone)
	l.client, err = dnswire.NewClientConn(link, dnswire.ClientConfig{Zone: zone, Profile: dnswire.Native, Auto: true})
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { l.client.Close() })
	go func(c *dnswire.ClientConn) {
		buf := make([]byte, 4096)
		for {
			if _, _, err := c.ReadFrom(buf); err != nil {
				return
			}
			now := time.Now().UnixNano()
			if was := l.last.Swap(now); was > 0 && now-was > l.gap.Load() {
				l.gap.Store(now - was)
			}
			l.got.Add(1)
		}
	}(l.client)
}

// talk sends a packet every so often, each of which comes back, for so long, and says how
// many did.
func (l *itsLab) talk(every, lasts time.Duration) int {
	was := l.got.Load()
	for end := time.Now().Add(lasts); time.Now().Before(end); time.Sleep(every) {
		l.client.WriteTo([]byte(fmt.Sprintf("packet %d", rand.Uint64())), nil)
	}
	return int(l.got.Load() - was)
}

func (l *itsLab) stats() ItselfStats {
	st, ok := l.d.Itself()
	if !ok {
		l.t.Fatal("the carrier does not know of the server itself")
	}
	return st
}

// until waits for what ok says, up to so long, and says how long that took.
func (l *itsLab) until(what string, lasts time.Duration, ok func() bool) time.Duration {
	l.t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > lasts {
			l.t.Fatalf("not within %v: %s (%+v)", lasts, what, l.stats())
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

// Where the server itself answers, it is asked from the first query on, the queries go to it
// from then on, and to the resolver only now and then.
func TestTheServerItselfIsAsked(t *testing.T) {
	l := newItsLab(t, nil)
	l.client.WriteTo([]byte("first"), nil)
	took := l.until("an answer", time.Second, func() bool { return l.got.Load() > 0 })
	if took > 200*time.Millisecond {
		t.Errorf("the first answer took %v", took)
	}
	if st := l.stats(); !st.Open || st.Over != "udp" {
		t.Fatalf("%+v", st)
	}
	time.Sleep(200 * time.Millisecond)
	itself, resolver := l.itself.asked.Load(), l.resolver.asked.Load()
	if n := l.talk(5*time.Millisecond, 3*time.Second); n < 400 {
		t.Errorf("%d packets came back", n)
	}
	itself, resolver = l.itself.asked.Load()-itself, l.resolver.asked.Load()-resolver
	if itself < 300 || resolver > 4 || resolver < 1 {
		t.Errorf("the server was asked %d times itself, the resolver %d", itself, resolver)
	}
	if n := l.itself.under(itsZone); n > 0 {
		t.Errorf("%d queries went to the server itself under the tunnel's name", n)
	}
	for _, n := range itsNames {
		if l.itself.under(n) == 0 {
			t.Errorf("none went under %s", n)
		}
	}
	if n := l.itself.stream.Load(); n > 0 {
		t.Errorf("%d connections over TCP, while UDP answers", n)
	}
	if st := l.stats(); st.RTT < 30*time.Millisecond || st.RTT > 90*time.Millisecond {
		t.Errorf("a round trip of %v", st.RTT)
	}
}

// The resolver closed, the server answers over UDP alone, or over TCP alone: at once where
// UDP is refused, else after a second.
func TestTheServerItselfAlone(t *testing.T) {
	for _, c := range []struct {
		name   string
		before func(l *itsLab)
		over   string
		within time.Duration
	}{
		{"udp", func(l *itsLab) { l.itself.noTCP.Store(true) }, "udp", 200 * time.Millisecond},
		{"tcp", func(l *itsLab) { l.itself.noUDP.Store(true) }, "tcp", 1400 * time.Millisecond},
		{"udp refused", func(l *itsLab) { l.itself.udp.Close() }, "tcp", 500 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newItsLab(t, func(l *itsLab) { l.resolver.noUDP.Store(true); c.before(l) })
			l.client.WriteTo([]byte("first"), nil)
			took := l.until("an answer", 3*time.Second, func() bool { return l.got.Load() > 0 })
			if st := l.stats(); !st.Open || st.Over != c.over || took > c.within {
				t.Errorf("after %v: %+v", took, st)
			}
			if n := l.talk(10*time.Millisecond, 2*time.Second); n < 120 {
				t.Errorf("%d packets came back", n)
			}
		})
	}
}

// Where the server itself is closed, all goes as without it: it is asked little, over UDP
// and TCP, given up soon, and not asked again for long; the next link knows.
func TestTheServerItselfClosed(t *testing.T) {
	l := newItsLab(t, func(l *itsLab) { l.itself.noUDP.Store(true); l.itself.noTCP.Store(true) })
	l.client.WriteTo([]byte("first"), nil)
	if took := l.until("an answer", time.Second, func() bool { return l.got.Load() > 0 }); took > 300*time.Millisecond {
		t.Errorf("the first answer took %v", took)
	}
	if n := l.talk(40*time.Millisecond, 5*time.Second); n < 100 {
		t.Errorf("%d packets came back through the resolver", n)
	}
	st := l.stats()
	if st.Open || st.Opened || st.Why != ItselfSilent || st.Fails != 1 || time.Until(st.Again) < 25*time.Minute {
		t.Errorf("%+v", st)
	}
	asked := l.itself.asked.Load()
	if asked > 2*itsCopies || asked < 2 || l.itself.stream.Load() != 1 {
		t.Errorf("asked %d times over UDP, %d connections over TCP", asked, l.itself.stream.Load())
	}
	l.talk(40*time.Millisecond, 2*time.Second)
	l.client.Close()
	l.open()
	l.talk(40*time.Millisecond, 2*time.Second)
	if n := l.itself.asked.Load(); n != asked {
		t.Errorf("asked %d times more", n-asked)
	}
}

// An operator that takes the queries on port 53 to a resolver of its own is not the server.
func TestAnotherAnswersInItsPlace(t *testing.T) {
	l := newItsLab(t, func(l *itsLab) { l.itself.another.Store(true); l.itself.noTCP.Store(true) })
	if n := l.talk(40*time.Millisecond, 5*time.Second); n < 100 {
		t.Errorf("%d packets came back through the resolver", n)
	}
	if st := l.stats(); st.Open || st.Opened || st.Why != ItselfOther {
		t.Errorf("%+v", st)
	}
	if l.itself.stream.Load() == 0 {
		t.Error("the server was not asked over TCP")
	}
}

// Another's answer before the server's own does not stand in its way.
func TestAnAnswerBeforeItsOwn(t *testing.T) {
	l := newItsLab(t, func(l *itsLab) { l.resolver.noUDP.Store(true) })
	// One forged answer for each query, from the server's address.
	link, err := l.d.OpenLink(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	its := link.(*pool).its
	real := its.dialUDP
	its.dialUDP = func(ctx context.Context) (net.Conn, error) {
		c, err := real(ctx)
		if err != nil {
			return nil, err
		}
		return &forged{Conn: c, fake: make(chan []byte, 64)}, nil
	}
	zone, _ := dnswire.ParseZone(itsZone)
	c, err := dnswire.NewClientConn(link, dnswire.ClientConfig{Zone: zone, Profile: dnswire.Native, Auto: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.WriteTo([]byte("first"), nil)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 100)
	n, _, err := c.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "re:first" {
		t.Fatalf("%q, %v", buf[:n], err)
	}
}

// forged gives an answer of another's to each query before the genuine one.
type forged struct {
	net.Conn
	fake chan []byte
}

func (f *forged) Write(b []byte) (int, error) {
	var p dnsmessage.Parser
	h, _ := p.Start(b)
	q, _ := p.Question()
	resp, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true}, Questions: []dnsmessage.Question{q}}).Pack()
	f.fake <- resp
	return f.Conn.Write(b)
}

func (f *forged) Read(b []byte) (int, error) {
	select {
	case r := <-f.fake:
		return copy(b, r), nil
	default:
	}
	f.Conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	n, err := f.Conn.Read(b)
	if err != nil && timedOut(err) {
		return f.Read(b)
	}
	return n, err
}

// Stopped midway, over UDP and TCP or by a connection that is ended, the packets go on
// through the resolver within a second and a half; and once it is open again, it is asked
// again.
func TestTheServerItselfFallsSilent(t *testing.T) {
	for _, c := range []struct {
		name   string
		before func(l *itsLab)
	}{
		{"udp", func(*itsLab) {}},
		{"tcp", func(l *itsLab) { l.itself.noUDP.Store(true) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newItsLab(t, c.before)
			l.talk(30*time.Millisecond, 2500*time.Millisecond)
			if st := l.stats(); !st.Open || st.Over != c.name {
				t.Fatalf("%+v", st)
			}
			l.gap.Store(0)
			l.itself.noUDP.Store(true)
			l.itself.noTCP.Store(true)
			if n := l.talk(30*time.Millisecond, 5*time.Second); n < 100 {
				t.Errorf("%d packets came back once it was silent", n)
			}
			if gap := time.Duration(l.gap.Load()); gap > 1500*time.Millisecond {
				t.Errorf("for %v nothing came", gap)
			} else {
				t.Logf("the longest gap was %v", gap)
			}
			if st := l.stats(); st.Open || !st.Opened || st.Why != ItselfFell {
				t.Errorf("%+v", st)
			}
			l.itself.noUDP.Store(c.name == "tcp")
			l.itself.noTCP.Store(false)
			start := time.Now()
			for !l.stats().Open {
				if time.Since(start) > 15*time.Second {
					t.Fatalf("not asked again: %+v", l.stats())
				}
				l.talk(30*time.Millisecond, 100*time.Millisecond)
			}
			t.Logf("asked again after %v", time.Since(start).Round(100*time.Millisecond))
		})
	}
}

// Where it did not answer on the network before, it is not asked; but where no resolver
// answers, it is all the same.
func TestTheServerItselfWhereItDidNotAnswer(t *testing.T) {
	l := newItsLab(t, func(l *itsLab) {
		l.d.cfg.itself.Until, l.d.cfg.itself.Fails = time.Now().Add(time.Hour), 1
	})
	l.talk(40*time.Millisecond, 2*time.Second)
	if n := l.itself.asked.Load(); n > 0 {
		t.Errorf("asked %d times", n)
	}
	l.client.Close()
	l.resolver.noUDP.Store(true)
	l.d.mu.Lock()
	l.d.services = nil
	l.d.mu.Unlock()
	l.open()
	start := time.Now()
	for !l.stats().Open {
		if time.Since(start) > 25*time.Second {
			t.Fatalf("not asked where nothing else answers: %+v", l.stats())
		}
		l.talk(40*time.Millisecond, 200*time.Millisecond)
	}
	t.Logf("asked after %v", time.Since(start).Round(100*time.Millisecond))
}

// On a line that loses some, what is lost is asked again, soon: the packets come, however
// the session above would see to them.
func TestWhatIsLostIsAskedAgain(t *testing.T) {
	l := newItsLab(t, func(l *itsLab) { l.itself.loss.Store(8); l.resolver.noUDP.Store(true) })
	l.until("an answer", 3*time.Second, func() bool {
		l.client.WriteTo([]byte("first"), nil)
		time.Sleep(50 * time.Millisecond)
		return l.stats().Open
	})
	time.Sleep(300 * time.Millisecond)
	const sent = 600
	was := l.got.Load()
	for i := range sent {
		l.client.WriteTo([]byte(fmt.Sprintf("packet %d of those", i)), nil)
		time.Sleep(4 * time.Millisecond)
	}
	time.Sleep(time.Second)
	// Each query is lost one way or the other in fifteen of a hundred.
	if n := l.got.Load() - was; n < sent*98/100 {
		t.Errorf("%d of %d packets came back", n, sent)
	}
	if st := l.stats(); !st.Open {
		t.Errorf("%+v", st)
	}
}

// What is only late is not taken for lost, but for a few: not where some answers come late,
// nor where the sockets go ways of different lengths; and one asked again too early does not
// make others be.
func TestWhatIsLateIsNotTakenForLost(t *testing.T) {
	for name, set := range map[string]func(b *between){
		"some come late":  func(b *between) { b.late.Store(4) },
		"ways of lengths": func(b *between) { b.apart.Store(true) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newItsLab(t, func(l *itsLab) { l.resolver.noUDP.Store(true) })
			l.until("an answer", 3*time.Second, func() bool {
				l.client.WriteTo([]byte("first"), nil)
				time.Sleep(50 * time.Millisecond)
				return l.stats().Open
			})
			time.Sleep(300 * time.Millisecond)
			set(l.itself)
			again, asked := l.itself.again.Load(), l.itself.asked.Load()
			l.talk(2*time.Millisecond, 4*time.Second)
			again, asked = l.itself.again.Load()-again, l.itself.asked.Load()-asked
			t.Logf("%d queries, %d of them asked again", asked, again)
			if asked < 1000 || again > asked*6/100 {
				t.Errorf("%d of %d queries were asked again", again, asked)
			}
			if st := l.stats(); !st.Open {
				t.Errorf("%+v", st)
			}
		})
	}
}

// Not many ports are asked from, however much is asked; and where a network lets so many
// packets through from one, another is taken soon.
func TestThePortsItIsAskedFrom(t *testing.T) {
	for _, most := range []int64{0, 40} {
		t.Run(fmt.Sprint(most), func(t *testing.T) {
			t.Parallel()
			l := newItsLab(t, func(l *itsLab) { l.resolver.noUDP.Store(true) })
			l.until("an answer", 3*time.Second, func() bool {
				l.client.WriteTo([]byte("first"), nil)
				time.Sleep(50 * time.Millisecond)
				return l.stats().Open
			})
			time.Sleep(300 * time.Millisecond)
			l.itself.most.Store(most)
			ports, asked := l.itself.ports.Load(), l.itself.asked.Load()
			got := l.talk(2*time.Millisecond, 5*time.Second)
			ports, asked = l.itself.ports.Load()-ports, l.itself.asked.Load()-asked
			t.Logf("%d queries from %d ports, and %d packets came back", asked, ports, got)
			if most == 0 && ports > 12 {
				t.Errorf("%d queries from %d ports", asked, ports)
			}
			// Some 1,900 and 1,600 do on a machine that does nothing else, 1,300 on a busy one.
			if got < 900 {
				t.Errorf("%d packets came back", got)
			}
			if st := l.stats(); !st.Open {
				t.Errorf("%+v", st)
			}
		})
	}
}

// How the server and its names stand in a link.
func TestItselfKey(t *testing.T) {
	for _, c := range []struct {
		addr  string
		names []string
		key   string
	}{
		{"203.0.113.5:53", nil, "203.0.113.5"},
		{"203.0.113.5:5353", nil, "203.0.113.5:5353"},
		{"[2001:db8::1]:53", nil, "2001:db8::1"},
		{"[2001:db8::1]:5353", nil, "[2001:db8::1]:5353"},
		{"203.0.113.5:53", []string{"a.example", "b.example"}, "https://203.0.113.5/a.example,b.example"},
		{"203.0.113.5:5353", []string{"a.example"}, "https://203.0.113.5:5353/a.example"},
		{"[2001:db8::1]:53", []string{"a.example"}, "https://[2001:db8::1]/a.example"},
	} {
		addr := netip.MustParseAddrPort(c.addr)
		key := ItselfKey(addr, c.names)
		if key != c.key {
			t.Errorf("%s under %v is %q, want %q", c.addr, c.names, key, c.key)
		}
		if _, err := ParseResolver(key); err != nil {
			t.Errorf("%q: an older version would refuse it: %v", key, err)
		}
		got, names, err := ParseItselfKey(key)
		if err != nil || got != addr || !slices.Equal(names, c.names) {
			t.Errorf("%q is %v under %v (%v)", key, got, names, err)
		}
	}
	for _, bad := range []string{"", "x", "tcp://203.0.113.5", "tls://a.example#203.0.113.5", "https://203.0.113.5/", "https://203.0.113.5/a", "https://203.0.113.5/a.example,", "https://dns.example/a.example#203.0.113.5"} {
		if a, n, err := ParseItselfKey(bad); err == nil {
			t.Errorf("%q is taken: %v %v", bad, a, n)
		}
	}
}
