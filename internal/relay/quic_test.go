// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/quicinitial"
	"github.com/iprodev/novracore/internal/quicinitial/initialtest"
	"github.com/iprodev/novracore/internal/transport"
)

// byName is a router that blocks the names that blocks says, and that knows of the
// connection a flow goes on with where known is set, and refuses it with refused. It
// keeps what it was asked.
type byName struct {
	names, protocols bool
	attrs            bool
	blocks           func(name string) bool
	known            bool
	refused          error
	through          Outbound // for what is no QUIC to an address

	mu           sync.Mutex
	asked        []string
	open, opened int
}

func (r *byName) Names() bool       { return r.names }
func (r *byName) Protocols() bool   { return r.protocols }
func (r *byName) Attrs(uint16) bool { return r.attrs }

func (r *byName) say(format string, a ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, fmt.Sprintf(format, a...))
}

func (r *byName) said() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.asked)
}

func (r *byName) Decide(_ context.Context, network string, _ transport.Address, seen Seen) (Outbound, error) {
	r.say("%s %q %q", network, seen.Name, seen.Protocol)
	if r.attrs {
		r.say("%v", seen.Attrs)
	}
	return r.through, nil
}

// proxyTo is a proxy that reaches one address, whatever it is asked for.
type proxyTo struct{ addr string }

func (p proxyTo) DialStream(context.Context, transport.Address) (net.Conn, error) {
	return net.Dial("tcp", p.addr)
}
func (p proxyTo) DialPacket(context.Context, transport.Address) (net.Conn, error) {
	return net.Dial("udp", p.addr)
}

func (r *byName) DecideQUIC(_ context.Context, _ transport.Address, name string) (Outbound, func() func(), error) {
	r.say("quic %q", name)
	if r.blocks != nil && r.blocks(name) {
		return nil, nil, errors.New("blocked")
	}
	return nil, r.flow, nil
}

func (r *byName) ContinueQUIC(context.Context, transport.Address) (Outbound, func() func(), bool, error) {
	r.say("goes on")
	return nil, r.flow, r.known, r.refused
}

// flow notes that one was opened, and that it is over.
func (r *byName) flow() func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.open, r.opened = r.open+1, r.opened+1
	return func() { r.mu.Lock(); r.open--; r.mu.Unlock() }
}

// flows is a relay with that router before a destination that keeps what it gets, and
// answers each datagram with its number.
type flows struct {
	s    *Server
	r    *byName
	dst  transport.Address
	mu   sync.Mutex
	got  [][]byte
	when []time.Time
}

func newFlows(t *testing.T, r *byName) *flows {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	f := &flows{r: r, dst: transport.AddressFromAddrPort(pc.LocalAddr().(*net.UDPAddr).AddrPort())}
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			f.mu.Lock()
			f.got = append(f.got, bytes.Clone(buf[:n]))
			f.when = append(f.when, time.Now())
			answer := fmt.Sprint(len(f.got))
			f.mu.Unlock()
			pc.WriteToUDPAddrPort([]byte(answer), from)
		}
	}()
	f.s = &Server{Policy: Policy{AllowPrivate: true}, Route: r}
	return f
}

func (f *flows) datagrams() ([][]byte, []time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got), slices.Clone(f.when)
}

// open opens a flow to dst over a connection of the system's, which holds what is sent.
func (f *flows) open(t *testing.T, dst transport.Address) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go f.s.Handle(context.Background(), server)
	client.SetDeadline(time.Now().Add(10 * time.Second))
	if err := Packet(client, dst); err != nil {
		t.Fatal(err)
	}
	return client
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("%s: not in 5 seconds", what)
		}
	}
}

var clientID = []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

// hello returns the datagrams a browser begins a connection to name with: a ClientHello
// with a post-quantum key share, cut in the middle of the name, its end first, and data
// after it that nobody on the way can read.
func hello(version uint32, name string) [][]byte {
	h := initialtest.Hello(name, true)
	at := bytes.Index(h, []byte(name)) + len(name)/2
	c := &initialtest.Client{Version: version, DCID: clientID}
	return [][]byte{c.Initial(1250, initialtest.Crypto(at, h[at:at+700])), c.Initial(1250, initialtest.Crypto(at+700, h[at+700:]), initialtest.Crypto(0, h[:at])), c.ZeroRTT(1200)}
}

// What a browser begins with reaches the destination whole and in order, once its name
// was read, and the router is asked about that name; what is no QUIC waits for nothing,
// and a flow that goes on with a connection is told as one.
func TestNamesOfQUIC(t *testing.T) {
	const name = "www.example.com"
	small := initialtest.Hello(name, false)
	one := func() [][]byte {
		c := &initialtest.Client{Version: quicinitial.Version1, DCID: clientID}
		return [][]byte{append(c.Initial(0, initialtest.Crypto(0, small)), c.ZeroRTT(950)...), c.ZeroRTT(1200)}
	}
	goesOn := func(n int) []byte { return append([]byte{0x40 | byte(n)}, make([]byte, 1199)...) }
	for what, tc := range map[string]struct {
		sent  [][]byte
		known bool
		asked string
	}{
		"in one, with 0-RTT":               {one(), false, `quic "www.example.com"`},
		"in two, cut and mixed":            {hello(quicinitial.Version1, name), false, `quic "www.example.com"`},
		"in two, cut and mixed, version 2": {hello(quicinitial.Version2, name), false, `quic "www.example.com"`},
		"a connection that goes on":        {[][]byte{goesOn(1), goesOn(2)}, true, `goes on`},
		"one that is not known":            {[][]byte{goesOn(1), goesOn(2)}, false, `goes on, udp "" ""`},
		"a game that begins with a letter": {[][]byte{[]byte("one"), []byte("two")}, false, `goes on, udp "" ""`},
		"a game":                           {[][]byte{[]byte("\x01first"), []byte("\x02second"), []byte("\x03third")}, false, `udp "" ""`},
	} {
		f := newFlows(t, &byName{names: true, known: tc.known})
		c := f.open(t, f.dst)
		began := time.Now()
		for _, d := range tc.sent {
			if err := writeDatagram(c, d); err != nil {
				t.Fatal(err)
			}
		}
		eventually(t, what, func() bool { got, _ := f.datagrams(); return len(got) == len(tc.sent) })
		got, when := f.datagrams()
		for i := range got {
			if !bytes.Equal(got[i], tc.sent[i]) {
				t.Errorf("%s: the %dth that came is not the %dth that was sent", what, i, i)
			}
		}
		if took := when[len(when)-1].Sub(began); took > sniffWait/2 {
			t.Errorf("%s: it took %v", what, took)
		}
		if asked := strings.Join(f.r.said(), ", "); asked != tc.asked {
			t.Errorf("%s: the router was asked %s, want %s", what, asked, tc.asked)
		}
		// Answers come back, more goes on, and the way it took is told as over once
		// the flow is.
		buf := make([]byte, 100)
		if n, err := readDatagram(c, buf); err != nil || string(buf[:n]) != "1" {
			t.Errorf("%s: the answer is %q, %v", what, buf[:n], err)
		}
		writeDatagram(c, []byte("later"))
		eventually(t, what, func() bool { got, _ := f.datagrams(); return len(got) == len(tc.sent)+1 })
		c.Close()
		eventually(t, what+", over", func() bool { f.r.mu.Lock(); defer f.r.mu.Unlock(); return f.r.open == 0 })
	}
}

// A name that does not come is waited for no longer than said, and what was held goes on
// then, also where the deadline came in the middle of a datagram; and it is not waited
// for where the first cannot be read, no rule asks for names, or the name is known.
func TestNamesOfQUICThatDoNotCome(t *testing.T) {
	const name = "www.example.com"
	sent := hello(quicinitial.Version1, name)
	broken := bytes.Clone(sent[0])
	broken[900] ^= 1
	for what, tc := range map[string]struct {
		r     *byName
		by    string // the destination's name, if it has one
		first []byte
		waits bool
		asked string
	}{
		"half a name":             {&byName{names: true}, "", sent[0], true, `quic ""`},
		"damaged":                 {&byName{names: true}, "", broken, false, `quic ""`},
		"rules for protocols":     {&byName{protocols: true}, "", sent[0], false, `quic ""`},
		"a destination by a name": {&byName{names: true, protocols: true}, "www.example.test", sent[0], false, `udp "" "quic"`},
	} {
		f := newFlows(t, tc.r)
		dst := f.dst
		if tc.by != "" { // which is not looked up here
			dst, _ = transport.ParseAddress(net.JoinHostPort(tc.by, fmt.Sprint(f.dst.Port())))
			tc.r.through = proxyTo{f.dst.String()}
		}
		c := f.open(t, dst)
		began := time.Now()
		writeDatagram(c, tc.first)
		// The next comes in two parts, the second after the wait.
		later := []byte("\x00something later, in two parts")
		frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(later))), later...)
		time.Sleep(10 * time.Millisecond)
		c.Write(frame[:7])
		eventually(t, what, func() bool { got, _ := f.datagrams(); return len(got) == 1 })
		_, when := f.datagrams()
		if took := when[0].Sub(began); tc.waits && (took < sniffWait || took > sniffWait+100*time.Millisecond) || !tc.waits && took > sniffWait/2 {
			t.Errorf("%s: the first went on after %v", what, took)
		}
		c.Write(frame[7:])
		writeDatagram(c, []byte("the last"))
		eventually(t, what, func() bool { got, _ := f.datagrams(); return len(got) == 3 })
		if got, _ := f.datagrams(); !bytes.Equal(got[0], tc.first) || !bytes.Equal(got[1], later) || string(got[2]) != "the last" {
			t.Errorf("%s: what came is not what was sent", what)
		}
		if asked := tc.r.said(); len(asked) != 1 || asked[0] != tc.asked {
			t.Errorf("%s: the router was asked %q, want %q", what, asked, tc.asked)
		}
	}
}

// A QUIC flow that is refused is not ended at once, and nothing of it gets through as
// long as the browser may send: were it ended, the next datagram would begin another.
func TestARefusedQUICFlowIsSwallowed(t *testing.T) {
	const name = "bad.example.com"
	for what, tc := range map[string]struct {
		r    *byName
		sent [][]byte
	}{
		"a blocked name":           {&byName{names: true, blocks: func(n string) bool { return n == name }}, hello(quicinitial.Version1, name)},
		"goes on, two ways known":  {&byName{names: true, known: true, refused: errors.New("which way?")}, [][]byte{append([]byte{0x55}, make([]byte, 1199)...)}},
		"blocked, no name is read": {&byName{protocols: true, blocks: func(n string) bool { return n == "" }}, hello(quicinitial.Version1, name)},
	} {
		f := newFlows(t, tc.r)
		f.s.swallow = 600 * time.Millisecond
		c := f.open(t, f.dst)
		began := time.Now()
		for i := range 40 {
			if err := writeDatagram(c, tc.sent[i%len(tc.sent)]); err != nil {
				t.Errorf("%s: the flow was ended after %v", what, time.Since(began))
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		_, err := c.Read(make([]byte, 1))
		if took := time.Since(began); !errors.Is(err, io.EOF) || took < 550*time.Millisecond || took > 900*time.Millisecond {
			t.Errorf("%s: %v after %v, want the end after 600ms", what, err, took)
		}
		if got, _ := f.datagrams(); len(got) != 0 {
			t.Errorf("%s: %d datagrams got through", what, len(got))
		}
	}
}

// An outbound that does not answer, or carries no datagrams, is as a refusal.
func TestAQUICFlowWhoseProxyFails(t *testing.T) {
	f := newFlows(t, &byName{names: true})
	f.s.Route = failingRouter{f.r}
	f.s.swallow = 300 * time.Millisecond
	c := f.open(t, f.dst)
	began := time.Now()
	for _, d := range hello(quicinitial.Version1, "www.example.com") {
		writeDatagram(c, d)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || time.Since(began) < 250*time.Millisecond {
		t.Errorf("%v after %v", err, time.Since(began))
	}
	if got, _ := f.datagrams(); len(got) != 0 {
		t.Errorf("%d datagrams got through", len(got))
	}
	if f.r.opened != 0 {
		t.Error("the way of a flow that never was open is told as one")
	}
	// What is not known to be QUIC is ended at once, and can try again.
	c = f.open(t, f.dst)
	began = time.Now()
	writeDatagram(c, []byte("a game"))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || time.Since(began) > 200*time.Millisecond {
		t.Errorf("a game: %v after %v", err, time.Since(began))
	}
}

type failingRouter struct{ *byName }

func (r failingRouter) DecideQUIC(ctx context.Context, dst transport.Address, name string) (Outbound, func() func(), error) {
	_, opened, _ := r.byName.DecideQUIC(ctx, dst, name)
	return failing{}, opened, nil
}
func (r failingRouter) Decide(context.Context, string, transport.Address, Seen) (Outbound, error) {
	return failing{}, nil
}

type failing struct{}

func (failing) DialStream(context.Context, transport.Address) (net.Conn, error) {
	return nil, errors.New("no proxy")
}
func (failing) DialPacket(context.Context, transport.Address) (net.Conn, error) {
	return nil, errors.New("no proxy")
}

// A guard is shown all that was held, in its order, before any of it goes on.
func TestAGuardSeesWhatWasHeld(t *testing.T) {
	f := newFlows(t, &byName{names: true})
	g := &orderGuard{}
	f.s.Guard = g
	c := f.open(t, f.dst)
	sent := hello(quicinitial.Version1, "www.example.com")
	for _, d := range sent {
		writeDatagram(c, d)
	}
	eventually(t, "all", func() bool { got, _ := f.datagrams(); return len(got) == len(sent) })
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.seen) != 3 || !bytes.Equal(g.seen[0], sent[0]) || !bytes.Equal(g.seen[1], sent[1]) || !bytes.Equal(g.seen[2], sent[2]) {
		t.Errorf("the guard saw %d datagrams, or not as they were sent", len(g.seen))
	}
}

type orderGuard struct {
	mu   sync.Mutex
	seen [][]byte
}

func (g *orderGuard) Reach(context.Context, string, transport.Address) error { return nil }
func (g *orderGuard) First(context.Context, string, transport.Address) func([]byte) (bool, error) {
	return func(p []byte) (bool, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.seen = append(g.seen, bytes.Clone(p))
		return len(g.seen) < 3, nil
	}
}

// With no rule for names or protocols nothing is read before the destination is there:
// one that is refused is told so, as it always was.
func TestNothingIsReadWithoutARuleForIt(t *testing.T) {
	r := &byName{}
	s := &Server{Policy: Policy{Ports: []uint16{53}}, Route: r}
	err := Packet(serve(t, s), transport.AddressFromAddrPort(netip.MustParseAddrPort("192.0.2.1:443")))
	if transport.CodeOf(err) != transport.DialNotAllowed {
		t.Errorf("%v, want not allowed", err)
	}
	f := newFlows(t, r)
	c := f.open(t, f.dst)
	writeDatagram(c, hello(quicinitial.Version1, "www.example.com")[0])
	eventually(t, "the first", func() bool { got, _ := f.datagrams(); return len(got) == 1 })
	if asked := r.said(); len(asked) != 1 || asked[0] != `udp "" ""` {
		t.Errorf("the router was asked %q", asked)
	}
}
