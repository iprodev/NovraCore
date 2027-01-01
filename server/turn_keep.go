// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !android

package server

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/turn/v4"

	"github.com/iprodev/novracore/internal/stunmsg"
)

// A client of the relay keeps its allocation and its channel for as long as it
// sends. TURN has it ask for both anew within ten minutes, and a browser asks
// after nine; but by a clock that stands still while a phone sleeps, so that
// one that slept for more than a minute meanwhile asks too late, and its way
// ends in the middle of a session. pion counts from the client's last Refresh
// alone, so the relay asks in the place of a client that sends: a Refresh goes
// to pion as if the client had sent it, and the answer goes to no one. What a
// client itself asks for is answered as ever, with ten minutes.

const (
	// keptFor is how long an allocation is kept after that, and keepEvery how
	// long after one asking the next packet leads to another: a client that is
	// gone is let go nine and a half to ten minutes after its last packet.
	keptFor   = 10 * time.Minute
	keepEvery = 30 * time.Second
	// channelsLast is how long a channel lasts: it goes with its allocation.
	channelsLast = 365 * 24 * time.Hour

	// A Refresh, and what it holds besides (RFC 8656, 17 and 18).
	turnRefresh  = 0x0004
	turnLifetime = 0x000D
	turnRealm    = 0x0014
	turnNonce    = 0x0015
)

// keeper knows the clients that have an allocation.
type keeper struct {
	key turn.AuthHandler // of a user's credentials, while they last

	mu      sync.Mutex
	clients map[clientKey]*keptClient
	nonce   string // the last pion gave: it takes one from anybody, for an hour
}

// clientKey is where a client sends from, and where to.
type clientKey struct{ src, dst netip.AddrPort }

func clientKeyOf(src, dst net.Addr) clientKey { return clientKey{plainAddr(src), plainAddr(dst)} }

func plainAddr(a net.Addr) (p netip.AddrPort) {
	switch a := a.(type) {
	case *net.UDPAddr:
		p = a.AddrPort()
	case *net.TCPAddr:
		p = a.AddrPort()
	}
	return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
}

type keptClient struct {
	from        net.Addr
	user, realm string
	asked       time.Time
}

func (k *keeper) created(src, dst net.Addr, user, realm string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.clients == nil {
		k.clients = map[clientKey]*keptClient{}
	}
	k.clients[clientKeyOf(src, dst)] = &keptClient{from: src, user: user, realm: realm, asked: time.Now()}
}

func (k *keeper) deleted(src, dst net.Addr) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.clients, clientKeyOf(src, dst))
}

// heard tells that something came from a client, and returns it where its
// allocation is to be asked for.
func (k *keeper) heard(key clientKey) *keptClient {
	k.mu.Lock()
	defer k.mu.Unlock()
	c := k.clients[key]
	if c == nil || time.Since(c.asked) < keepEvery {
		return nil
	}
	c.asked = time.Now()
	return c
}

// renewer asks on one of the connections that pion reads, in what it reads
// there. When pion reads on, it has answered what it read last.
type renewer struct {
	*keeper
	due   *keptClient             // whose allocation is to be asked for
	asked atomic.Pointer[renewal] // what pion was asked last
}

type renewal struct {
	id     [12]byte
	client *keptClient
	nonce  string // the one pion wants, where it did not take the one it got
	again  bool
}

// next is what pion is to read before anything else, and who from; nil if
// nothing is.
func (r *renewer) next() ([]byte, net.Addr) {
	was := r.asked.Load()
	if was == nil && r.due == nil {
		return nil, nil
	}
	r.asked.Store(nil)
	q := &renewal{client: r.due}
	r.mu.Lock()
	if was != nil && was.nonce != "" && !was.again {
		q.client, q.again, r.nonce = was.client, true, was.nonce
	}
	nonce := r.nonce
	r.mu.Unlock()
	r.due = nil
	if q.client == nil {
		return nil, nil
	}
	key, ok := r.key(q.client.user, q.client.realm, q.client.from)
	if !ok {
		return nil, nil // its credentials are over
	}
	rand.Read(q.id[:])
	b := stunmsg.New(turnRefresh, q.id)
	b.Add(turnLifetime, binary.BigEndian.AppendUint32(nil, uint32(keptFor/time.Second)))
	b.Add(stunmsg.AttrUsername, []byte(q.client.user))
	b.Add(turnRealm, []byte(q.client.realm))
	b.Add(turnNonce, []byte(nonce))
	b.Integrity(string(key))
	r.asked.Store(q)
	return b.B, q.client.from
}

// answers says whether b, which pion sends, answers what the relay asked.
func (r *renewer) answers(b []byte) bool {
	q := r.asked.Load()
	if q == nil {
		return false
	}
	m, ok := stunmsg.Parse(b)
	if !ok || m.ID != q.id {
		return false
	}
	if n, ok := m.Get(turnNonce); ok {
		q.nonce = string(n.Value)
	}
	return true
}

// keptPackets is the relay's UDP socket.
type keptPackets struct {
	net.PacketConn
	renewer
}

func (c *keptPackets) ReadFrom(b []byte) (int, net.Addr, error) {
	if m, from := c.next(); m != nil {
		return copy(b, m), from, nil
	}
	n, from, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		c.due = c.heard(clientKeyOf(from, c.LocalAddr()))
	}
	return n, from, err
}

func (c *keptPackets) WriteTo(b []byte, to net.Addr) (int, error) {
	if c.answers(b) {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, to)
}

// keptListener is where the relay's clients come over TCP.
type keptListener struct {
	net.Listener
	*keeper
}

func (l *keptListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &keptStream{Conn: c, renewer: renewer{keeper: l.keeper}, client: clientKeyOf(c.RemoteAddr(), c.LocalAddr())}, nil
}

// keptStream is a client's TCP connection: messages one after the other, and
// what the relay asks goes between two.
type keptStream struct {
	net.Conn
	renewer
	client clientKey

	head []byte // of the message that is being read, as much as has come of 4 bytes
	rest int    // of that message, what is to come after them
}

func (c *keptStream) Read(b []byte) (int, error) {
	if len(c.head) == 0 {
		if m, _ := c.next(); m != nil {
			return copy(b, m), nil
		}
	} else if c.due != nil {
		// No further than to its end.
		b = b[:min(len(b), max(4-len(c.head), c.rest))]
	}
	n, err := c.Conn.Read(b)
	c.passed(b[:n])
	if n > 0 && c.due == nil {
		c.due = c.heard(c.client)
	}
	return n, err
}

// passed follows where the messages end: STUN's with a header of 20 bytes, and
// a channel's with one of 4, made up to whole words.
func (c *keptStream) passed(b []byte) {
	for len(b) > 0 {
		if len(c.head) < 4 {
			n := min(4-len(c.head), len(b))
			c.head, b = append(c.head, b[:n]...), b[n:]
			if len(c.head) < 4 {
				return
			}
			c.rest = int(binary.BigEndian.Uint16(c.head[2:]))
			if c.head[0]&0xc0 == 0 {
				c.rest += stunmsg.Header - 4
			} else {
				c.rest = (c.rest + 3) &^ 3
			}
		}
		n := min(c.rest, len(b))
		c.rest, b = c.rest-n, b[n:]
		if c.rest == 0 {
			c.head = c.head[:0]
		}
	}
}

func (c *keptStream) Write(b []byte) (int, error) {
	if c.answers(b) {
		return len(b), nil
	}
	return c.Conn.Write(b)
}
