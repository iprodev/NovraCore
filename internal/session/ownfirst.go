// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
)

// A way over UDP whose link says that packets written for the network go ahead of its own
// (udpway.FirstOwn) is given them by the engine (transport.Env.Firsts): some beginnings,
// one of which gets through where the others do not. Each is tried with a connection of its
// own, over a socket of its own: until QUIC's handshake is over the server answers the
// first address alone that the connection came from, and a filter goes by what came first
// on a flow.

// ownWaits is how long a connection behind one of them waits for its first answer, as long
// as a port that was lent a call's beginning (udpway).
const ownWaits = 2 * time.Second

var (
	// errNoneWritten is a way that is to begin with packets written for the network, on
	// one that nothing was written for.
	errNoneWritten = errors.New("session: nothing was written to go first on this network")
	errNotAnswered = errors.New("no answer to the connection behind it")
)

// beginning is what goes ahead of a connection's packets, where it was written: what makes
// it, and what is called once the far end has answered the connection itself. Of one that is
// begun beside others (firstMade), again is that one was begun behind the same before, and beside,
// that its first packets are to be of another size than those of that one, which was not answered.
type beginning struct {
	name          string
	make          func() [][]byte
	answered      func()
	again, beside bool
}

// behindEach has dial make a connection behind each of the beginnings there are, in turn,
// until one is made: the next where the one before was not answered within ownWaits. The
// last is waited for as any connection is.
func behindEach[T any](ctx context.Context, given func() transport.Firsts, dial func(context.Context, beginning) (T, error)) (T, error) {
	var none T
	var firsts transport.Firsts
	if given != nil {
		firsts = given()
	}
	err := errNoneWritten
	for i, r := range firsts.List {
		one, cancel := context.WithCancelCause(ctx)
		heard := make(chan struct{})
		var made T
		b := beginning{name: r.Name, make: r.Make, answered: sync.OnceFunc(func() { close(heard) })}
		var waits *time.Timer
		if i < len(firsts.List)-1 {
			waits = time.AfterFunc(ownWaits, func() {
				select {
				case <-heard:
				default:
					cancel(errNotAnswered)
				}
			})
		}
		made, err = dial(one, b)
		if waits != nil {
			waits.Stop()
		}
		cancel(err) // of a connection that is made it changes nothing
		if err == nil {
			firsts.Tell(r.Name, transport.FirstMade)
			return made, nil
		}
		select {
		case <-heard:
			firsts.Tell(r.Name, transport.FirstAnswered)
			return none, err // it got through: what failed is another matter
		default:
		}
		if ctx.Err() != nil {
			return none, ctx.Err()
		}
		firsts.Tell(r.Name, transport.FirstSilent)
	}
	return none, err
}

// goesFirst has c, or a socket to one peer, begin as b says, or in the way's own form
// first where that is another.
func goesFirst(c *udpway.HopperConfig, first string, b beginning) {
	if c.First = first; first == udpway.FirstOwn {
		c.Own = b.make
	}
}

func greeting(pc net.PacketConn, first string, b beginning) net.PacketConn {
	if first == udpway.FirstOwn {
		return udpway.GreetingWith(pc, b.make)
	}
	return udpway.Greeting(pc, first)
}

// answers is pc, which QUIC makes one connection over, calling b's answered when the first
// packet comes that is of that connection: one to the ID it gave as its own. What went
// ahead may be a whole packet of QUIC, and be answered as such by the server or a CDN; that
// says nothing of whether the connection gets through.
func answers(pc net.PacketConn, b beginning) net.PacketConn {
	if b.answered == nil {
		return pc
	}
	return &answersTo{PacketConn: pc, answered: b.answered}
}

type answersTo struct {
	net.PacketConn
	answered func()

	mu   sync.Mutex
	id   []byte // the connection's own; nil till it sent its first packet
	done bool
}

func (a *answersTo) WriteTo(p []byte, addr net.Addr) (int, error) {
	a.mu.Lock()
	if a.id == nil {
		if _, own, ok := longIDs(p); ok && len(own) > 0 {
			a.id = bytes.Clone(own)
		}
	}
	a.mu.Unlock()
	return a.PacketConn.WriteTo(p, addr)
}

func (a *answersTo) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := a.PacketConn.ReadFrom(p)
	if err == nil {
		a.mu.Lock()
		if !a.done && a.id != nil {
			to, _, long := longIDs(p[:n])
			if long && bytes.Equal(to, a.id) || !long && n > len(a.id) && p[0]&0x80 == 0 && bytes.Equal(p[1:1+len(a.id)], a.id) {
				a.done = true
				defer a.answered()
			}
		}
		a.mu.Unlock()
	}
	return n, addr, err
}

// longIDs returns the connection IDs of a packet of QUIC with a long header: whom it is to,
// and whose it is.
func longIDs(p []byte) (to, from []byte, ok bool) {
	if len(p) < 7 || p[0]&0x80 == 0 {
		return nil, nil, false
	}
	b := p[5:]
	if len(b) < 1+int(b[0])+1 {
		return nil, nil, false
	}
	to, b = b[1:1+int(b[0])], b[1+int(b[0]):]
	if len(b) < 1+int(b[0]) {
		return nil, nil, false
	}
	return to, b[1 : 1+int(b[0])], true
}

// SetReadBuffer and SetWriteBuffer are what QUIC asks of a socket.
func (a *answersTo) SetReadBuffer(n int) error {
	if c, ok := a.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return c.SetReadBuffer(n)
	}
	return nil
}

func (a *answersTo) SetWriteBuffer(n int) error {
	if c, ok := a.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return c.SetWriteBuffer(n)
	}
	return nil
}
