// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/transport"
)

// Carries asks resolvers, one after another, inside the tunnel of an exit, a
// question through it and waits for an answer, any answer, for up to ten seconds.
// A WireGuard endpoint that answers the handshake has proved nothing more: a
// censor may let handshakes through and drop what follows. This is what novra
// warp scan checks an endpoint with before it puts it into a link. The MASQUE
// exits ask the same when they connect (Warm).
func Carries(ctx context.Context, st transport.Stage, resolvers ...netip.Addr) error {
	d, ok := st.(transport.PacketDialer)
	if !ok || !st.Capabilities().Has(transport.CapDatagram) {
		return fmt.Errorf("exit %s carries no datagrams", st.Name())
	}
	ask := newAsker("", resolvers, func(ctx context.Context, to netip.AddrPort) (io.ReadWriteCloser, error) {
		conn, err := d.DialPacket(ctx, transport.AddressFromAddrPort(to))
		if err != nil {
			return nil, err
		}
		return packets{conn, net.UDPAddrFromAddrPort(to)}, nil
	})
	defer ask.close()
	ctx, cancel := context.WithTimeout(ctx, masqueProbeTimeout)
	defer cancel()
	if ask.untilAnswered(ctx) == nil {
		return fmt.Errorf("exit %s: nothing came back through the tunnel: no resolver inside it answered in %s", st.Name(), masqueProbeTimeout)
	}
	return nil
}

// packets is a datagram socket with one peer, as a connection to it.
type packets struct {
	net.PacketConn
	to net.Addr
}

func (p packets) Read(b []byte) (int, error) {
	n, _, err := p.ReadFrom(b)
	return n, err
}

func (p packets) Write(b []byte) (int, error) { return p.WriteTo(b, p.to) }

// asker asks resolvers through a tunnel where a name is, each question of the
// next of them: one that is out of reach, or answers for the tunnel's endpoint
// alone, does not say that nothing else is reached.
type asker struct {
	name      dnsmessage.Name
	resolvers []netip.Addr
	dial      func(ctx context.Context, to netip.AddrPort) (io.ReadWriteCloser, error)
	answers   chan []byte // one that came, until it is taken

	mu     sync.Mutex
	next   int
	conns  map[netip.Addr]io.ReadWriteCloser
	closed bool
	asked  map[uint16]time.Time // by the question's number
	took   time.Duration        // the last answer
}

// newAsker returns what asks resolvers for host's addresses; for those of a name
// everyone asks for where host is none.
func newAsker(host string, resolvers []netip.Addr, dial func(context.Context, netip.AddrPort) (io.ReadWriteCloser, error)) *asker {
	name, err := dnsmessage.NewName(host + ".")
	if _, address := netip.ParseAddr(host); err != nil || host == "" || address == nil {
		name = dnsmessage.MustNewName("cloudflare.com.")
	}
	return &asker{name: name, resolvers: resolvers, dial: dial, answers: make(chan []byte, 1), conns: map[netip.Addr]io.ReadWriteCloser{}, asked: map[uint16]time.Time{}}
}

// ask sends one question, to the resolver whose turn it is.
func (a *asker) ask(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || len(a.resolvers) == 0 {
		return net.ErrClosed
	}
	to := a.resolvers[a.next%len(a.resolvers)]
	a.next++
	conn := a.conns[to]
	if conn == nil {
		var err error
		if conn, err = a.dial(ctx, netip.AddrPortFrom(to, 53)); err != nil {
			return err
		}
		a.conns[to] = conn
		go a.read(conn)
	}
	var id [2]byte
	rand.Read(id[:])
	question := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(id[0])<<8 | uint16(id[1]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: a.name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	raw, err := question.Pack()
	if err != nil {
		return err
	}
	a.asked[question.ID] = time.Now()
	_, err = conn.Write(raw)
	return err
}

func (a *asker) read(conn io.Reader) {
	for {
		b := make([]byte, 1500)
		n, err := conn.Read(b)
		if err != nil {
			return
		}
		if n >= 2 {
			a.mu.Lock()
			if at, ok := a.asked[uint16(b[0])<<8|uint16(b[1])]; ok {
				a.took = time.Since(at)
			}
			a.mu.Unlock()
		}
		select {
		case a.answers <- b[:n]:
		default:
		}
	}
}

// untilAnswered asks every masqueProbeInterval until an answer comes, and returns
// it; nil where ctx is done first.
func (a *asker) untilAnswered(ctx context.Context) []byte {
	for ctx.Err() == nil {
		if err := a.ask(ctx); errors.Is(err, net.ErrClosed) {
			return nil
		}
		select {
		case answer := <-a.answers:
			return answer
		case <-time.After(masqueProbeInterval):
		case <-ctx.Done():
		}
	}
	return nil
}

// goOn goes on asking, every masqueProbeInterval, until ctx is done or a closed.
func (a *asker) goOn(ctx context.Context) {
	for {
		select {
		case <-time.After(masqueProbeInterval):
		case <-ctx.Done():
			return
		}
		if errors.Is(a.ask(ctx), net.ErrClosed) {
			return
		}
	}
}

func (a *asker) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	for _, c := range a.conns {
		c.Close()
	}
}

// addressesIn returns the addresses an answer to a question for them gives.
func addressesIn(answer []byte) []netip.Addr {
	var m dnsmessage.Message
	if m.Unpack(answer) != nil {
		return nil
	}
	var out []netip.Addr
	for _, r := range m.Answers {
		if a, ok := r.Body.(*dnsmessage.AResource); ok {
			out = append(out, netip.AddrFrom4(a.A))
		}
	}
	return out
}
