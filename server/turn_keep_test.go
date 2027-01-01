// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !android

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/turn/v4"

	"github.com/iprodev/novracore/internal/stunmsg"
	"github.com/iprodev/novracore/internal/turnc"
)

// A phone whose own askings for its allocation and its channel come too late, as
// they do where it sleeps, keeps both for as long as it sends, over UDP and over
// TCP; it is told ten minutes and sees no answer to what the relay asked itself.
// Once it is gone, its relay is let go within ten minutes, as is one whose
// credentials are over. All of it in the time it takes: the clock is the test's.
func TestARelayIsKeptWhileItsClientSends(t *testing.T) {
	const secret = "the-relays-shared-secret"
	peer := &net.UDPAddr{IP: net.IP{192, 0, 2, 7}, Port: 443}
	relayAt := func(tcp bool) net.Addr {
		if tcp {
			return &net.TCPAddr{IP: net.IP{192, 0, 2, 1}, Port: 3478}
		}
		return &net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Port: 3478}
	}
	for _, over := range []string{"UDP", "TCP"} {
		t.Run(over, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pc, ln := newMemPackets(relayAt(false)), &memListener{at: relayAt(true), conns: make(chan net.Conn), done: make(chan struct{})}
				var clients relayed
				s, err := turnServer("relay.test", secret, pc, ln, func() turn.RelayAddressGenerator { return echoes{} }, func(net.Addr, net.IP) bool { return true }, &clients)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()

				dial := func(port int, credentials time.Duration) (*turnc.Conn, *lateClient) {
					user, pass, err := turnCredentials(secret, "alice", time.Now().Add(credentials))
					if err != nil {
						t.Fatal(err)
					}
					l := &lateClient{t: t, asked: map[[12]byte]bool{}}
					if over == "UDP" {
						own := newMemPackets(&net.UDPAddr{IP: net.IP{198, 51, 100, 9}, Port: port})
						own.to, pc.to = pc.deliver, own.deliver
						l.Carrier = turnc.OverUDP(own, pc.at)
					} else {
						near, far := net.Pipe()
						ln.conns <- addressed{far, ln.at, &net.TCPAddr{IP: net.IP{198, 51, 100, 9}, Port: port}}
						l.Carrier = turnc.OverStream(near)
					}
					c, err := turnc.Dial(t.Context(), l, turnc.Credentials{Username: user, Password: pass}, peer)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { c.Close() })
					time.Sleep(time.Second) // the channel is bound a moment later
					return c, l
				}
				// echoed says whether what c sends comes back from its peer.
				echoed := func(c *turnc.Conn) bool {
					want := []byte(time.Now().String())
					if _, err := c.WriteTo(want, peer); err != nil {
						return false
					}
					c.SetReadDeadline(time.Now().Add(time.Second))
					b := make([]byte, 1500)
					n, _, err := c.ReadFrom(b)
					return err == nil && bytes.Equal(b[:n], want)
				}

				c, l := dial(5000, 24*time.Hour)
				start := time.Now()
				for time.Since(start) < 3*time.Hour {
					time.Sleep(20 * time.Second)
					if !echoed(c) {
						t.Fatalf("its relay is gone after %v, though it sent all along", time.Since(start).Round(time.Second))
					}
				}
				// Asleep for most of the time.
				for range 3 {
					time.Sleep(9 * time.Minute)
					if !echoed(c) {
						t.Fatal("its relay is gone after nine minutes of silence")
					}
				}
				l.mu.Lock()
				if l.told != 600 || l.late == 0 {
					t.Errorf("it is told %d s, and asked too late %d times", l.told, l.late)
				}
				l.mu.Unlock()

				gone := func(what string, after time.Duration) {
					t.Helper()
					time.Sleep(after - 40*time.Second)
					if n := s.AllocationCount(); n != 1 {
						t.Errorf("%s: %d allocations %v before", what, n, 40*time.Second)
					}
					time.Sleep(41 * time.Second)
					clients.mu.Lock()
					defer clients.mu.Unlock()
					if n := s.AllocationCount(); n != 0 || len(clients.byPort) != 0 {
						t.Errorf("%s: %d allocations and %d clients after %v", what, n, len(clients.byPort), after)
					}
				}
				gone("a phone that is gone", 10*time.Minute)
				l.Carrier.Close()

				c, l = dial(5001, 2*time.Hour)
				for start = time.Now(); time.Since(start) < 2*time.Hour-time.Minute; time.Sleep(20 * time.Second) {
					if !echoed(c) {
						t.Fatalf("its relay is gone after %v", time.Since(start).Round(time.Second))
					}
				}
				for start = time.Now(); time.Since(start) < 11*time.Minute; time.Sleep(20 * time.Second) {
					echoed(c)
				}
				if n := s.AllocationCount(); n != 0 {
					t.Errorf("%d allocations with credentials that are over", n)
				}
				l.Carrier.Close()
			})
		})
	}
}

// What the relay asks on a TCP connection goes between two of the client's
// messages, in whatever pieces these come, and none of its answers to the client.
func TestAskingsGoBetweenMessages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rnd := rand.New(rand.NewPCG(1, 2))
		near, far := net.Pipe()
		src, dst := &net.TCPAddr{IP: net.IP{198, 51, 100, 9}, Port: 5000}, &net.TCPAddr{IP: net.IP{192, 0, 2, 1}, Port: 3478}
		k := &keeper{key: func(string, string, net.Addr) ([]byte, bool) { return []byte("key"), true }}
		k.created(src, dst, "alice", "relay.test")
		conn := &keptStream{Conn: far, renewer: renewer{keeper: k}, client: clientKeyOf(src, dst)}
		var all sync.WaitGroup
		defer all.Wait()
		defer conn.Close()

		// The client's: indications and what goes in a channel, of all sizes.
		var sent []byte
		var messages [][]byte
		for i := range 3000 {
			var m []byte
			if i%3 == 0 {
				b := stunmsg.New(0x0016, [12]byte{byte(i), byte(i >> 8)})
				b.Add(0x0013, make([]byte, rnd.IntN(1400)))
				m = b.B
			} else {
				n := rnd.IntN(1400)
				m = append(binary.BigEndian.AppendUint16([]byte{0x40, 0}, uint16(n)), make([]byte, (n+3)&^3)...)
			}
			messages, sent = append(messages, m), append(sent, m...)
		}
		all.Go(func() {
			for rest := sent; len(rest) > 0; {
				n := min(len(rest), 1+rnd.IntN([]int{3, 30, 300, 3000, 30000}[rnd.IntN(5)]))
				if _, err := near.Write(rest[:n]); err != nil {
					return
				}
				rest = rest[n:]
				time.Sleep(time.Duration(rnd.IntN(20)) * time.Second)
			}
		})
		all.Go(func() {
			if b, _ := io.ReadAll(near); len(b) != 0 {
				t.Errorf("the client was sent %x", b)
			}
		})

		// pion's part: message after message.
		var got []byte
		asked, nonces := 0, 0
		b := make([]byte, 1600)
		for len(messages) > 0 {
			n, err := conn.Read(b)
			if err != nil {
				t.Fatalf("%v, with %d messages to come", err, len(messages))
			}
			got = append(got, b[:n]...)
			for {
				size := len(got) + 1
				if len(got) >= 4 {
					size = int(binary.BigEndian.Uint16(got[2:]))
					if got[0]&0xc0 == 0 {
						size += 20
					} else {
						size = 4 + (size+3)&^3
					}
				}
				if len(got) < size {
					break
				}
				m := got[:size]
				got = got[size:]
				if q, ok := stunmsg.Parse(m); ok && q.Kind == turnRefresh {
					user, _ := q.Get(stunmsg.AttrUsername)
					nonce, _ := q.Get(turnNonce)
					if string(user.Value) != "alice" || !q.IntegrityOK("key") {
						t.Fatalf("it asked as %q", user.Value)
					}
					a := stunmsg.New(turnRefresh|0x0100, q.ID)
					if string(nonce.Value) != "nonce" {
						a = stunmsg.New(turnRefresh|0x0110, q.ID)
						a.Add(turnNonce, []byte("nonce"))
						nonces++
					} else {
						asked++
					}
					if n, err := conn.Write(a.B); n != len(a.B) || err != nil {
						t.Fatal(n, err)
					}
					continue
				}
				if !bytes.Equal(m, messages[0]) {
					t.Fatalf("a message is not as the client sent it, with %d to come", len(messages))
				}
				messages = messages[1:]
			}
		}
		if asked < 100 || nonces != 1 {
			t.Errorf("asked %d times, and told the nonce %d times", asked, nonces)
		}
	})
}

// lateClient is a phone whose askings are too late, all but the first of each
// kind: none of them arrives.
type lateClient struct {
	turnc.Carrier
	t *testing.T

	mu    sync.Mutex
	asked map[[12]byte]bool
	kinds [64]bool
	late  int
	told  int // the lifetime, in seconds
}

func (l *lateClient) Send(b []byte) error {
	if m, ok := stunmsg.Parse(b); ok {
		l.mu.Lock()
		first := !l.kinds[m.Kind%64]
		if _, signed := m.Get(stunmsg.AttrMessageIntegrity); signed {
			l.kinds[m.Kind%64] = true
		}
		l.asked[m.ID] = true
		if !first {
			l.late++
		}
		l.mu.Unlock()
		if !first {
			return nil
		}
	}
	return l.Carrier.Send(b)
}

func (l *lateClient) Recv() ([]byte, error) {
	b, err := l.Carrier.Recv()
	if m, ok := stunmsg.Parse(b); ok && err == nil {
		l.mu.Lock()
		defer l.mu.Unlock()
		if !l.asked[m.ID] && m.Kind != 0x0017 {
			l.t.Errorf("it is sent the answer %#04x to what it did not ask", m.Kind)
		}
		if life, ok := m.Get(turnLifetime); ok {
			l.told = int(binary.BigEndian.Uint32(life.Value))
		}
	}
	return b, err
}

// echoes are relays whose peers send back what they are sent.
type echoes struct{}

func (echoes) Validate() error { return nil }
func (echoes) AllocatePacketConn(string, int) (net.PacketConn, net.Addr, error) {
	c := newMemPackets(&net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Port: 40000})
	c.to = func(b []byte, _, to net.Addr) { c.deliver(b, to, nil) }
	return c, c.at, nil
}
func (echoes) AllocateConn(string, int) (net.Conn, net.Addr, error) { return nil, nil, io.EOF }

// memPackets is a UDP socket in memory: to is given what is sent on it.
type memPackets struct {
	at   net.Addr
	to   func(b []byte, from, to net.Addr)
	in   chan memPacket
	once sync.Once
	done context.Context
	stop context.CancelFunc
}

type memPacket struct {
	b    []byte
	from net.Addr
}

func newMemPackets(at net.Addr) *memPackets {
	c := &memPackets{at: at, in: make(chan memPacket, 100)}
	c.done, c.stop = context.WithCancel(context.Background())
	return c
}

func (c *memPackets) deliver(b []byte, from, _ net.Addr) {
	select {
	case c.in <- memPacket{bytes.Clone(b), from}:
	case <-c.done.Done():
	}
}

func (c *memPackets) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-c.in:
		return copy(b, p.b), p.from, nil
	case <-c.done.Done():
		return 0, nil, net.ErrClosed
	}
}

func (c *memPackets) WriteTo(b []byte, to net.Addr) (int, error) {
	c.to(b, c.at, to)
	return len(b), nil
}

func (c *memPackets) Close() error                   { c.stop(); return nil }
func (c *memPackets) LocalAddr() net.Addr            { return c.at }
func (*memPackets) SetDeadline(time.Time) error      { return nil }
func (*memPackets) SetReadDeadline(time.Time) error  { return nil }
func (*memPackets) SetWriteDeadline(time.Time) error { return nil }

// memListener gives the connections it is given.
type memListener struct {
	at    net.Addr
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *memListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *memListener) Addr() net.Addr { return l.at }

type addressed struct {
	net.Conn
	local, remote net.Addr
}

func (a addressed) LocalAddr() net.Addr  { return a.local }
func (a addressed) RemoteAddr() net.Addr { return a.remote }
