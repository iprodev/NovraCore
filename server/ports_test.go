// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/stunmsg"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
)

// stoppingNet is a network before a server's UDP ports that lets so many
// packets of each connection through, one of the client's sockets and one
// port, both ways together, and then stops it without a word; but for those
// that begin as a call does, with calls. What it lets through takes a while.
type stoppingNet struct {
	base, server int // its first port, and the server's
	most         int
	calls        bool
	conns        []*net.UDPConn
	up, down     chan underWay

	mu      sync.Mutex
	clients map[netip.AddrPort]*net.UDPConn // where a client's packets go on from
	packets map[string]int
	stopped map[string]bool
	call    map[string]bool // those that began as a call does
}

type underWay struct {
	at   time.Time
	send func()
}

func newStoppingNet(t *testing.T, server, ports, most int, calls bool, takes time.Duration) *stoppingNet {
	t.Helper()
	n := &stoppingNet{base: freeUDPRange(t, ports), server: server, most: most, calls: calls, up: make(chan underWay, 4096), down: make(chan underWay, 4096),
		clients: map[netip.AddrPort]*net.UDPConn{}, packets: map[string]int{}, stopped: map[string]bool{}, call: map[string]bool{}}
	over := make(chan struct{})
	for _, ch := range []chan underWay{n.up, n.down} {
		go func() {
			for {
				select {
				case u := <-ch:
					time.Sleep(time.Until(u.at))
					u.send()
				case <-over:
					return
				}
			}
		}()
	}
	for i := range ports {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: n.base + i})
		if err != nil {
			t.Fatal(err)
		}
		n.conns = append(n.conns, c)
	}
	for i, c := range n.conns {
		go func() {
			for {
				b := make([]byte, 2048)
				size, from, err := c.ReadFromUDPAddrPort(b)
				if err != nil {
					return
				}
				if out := n.on(from, takes); n.passes(from, i, b[:size]) {
					to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(n.server+i))
					n.up <- underWay{time.Now().Add(takes), func() { out.WriteToUDPAddrPort(b[:size], to) }}
				}
			}
		}()
	}
	t.Cleanup(func() {
		close(over)
		n.mu.Lock()
		defer n.mu.Unlock()
		for _, c := range n.conns {
			c.Close()
		}
		for _, c := range n.clients {
			c.Close()
		}
	})
	return n
}

// on is the socket the packets of client go on to the server from.
func (n *stoppingNet) on(client netip.AddrPort, takes time.Duration) *net.UDPConn {
	n.mu.Lock()
	defer n.mu.Unlock()
	if c := n.clients[client]; c != nil {
		return c
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		panic(err)
	}
	n.clients[client] = c
	go func() {
		for {
			b := make([]byte, 2048)
			size, from, err := c.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			if i := int(from.Port()) - n.server; i >= 0 && i < len(n.conns) && n.passes(client, i, nil) {
				n.down <- underWay{time.Now().Add(takes), func() { n.conns[i].WriteToUDPAddrPort(b[:size], client) }}
			}
		}
	}()
	return c
}

func (n *stoppingNet) passes(client netip.AddrPort, port int, p []byte) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	k := fmt.Sprint(client, " ", port)
	if m, ok := stunmsg.Parse(p); ok && n.packets[k] == 0 {
		_, ofACall := m.Get(stunmsg.AttrMessageIntegrity)
		n.call[k] = ofACall
	}
	if n.packets[k] >= n.most && !(n.calls && n.call[k]) {
		n.stopped[k] = true
		return false
	}
	n.packets[k]++
	return true
}

// Through a network that stops each connection after 40 packets, a way over
// QUIC goes on: over the next port once one was stopped, which begins as a call
// does; with that another is tried, as where one answers the other may not.
// Where the network lets those through, no other is ever stopped, or
// left before its time; where it does not, each is left before from then on. A
// way made after it, knowing, is never silent. So it is to a server with one
// port, over a socket after another.
func TestPortsAreLeftBeforeTheNetworkStopsThem(t *testing.T) {
	for _, tc := range []struct {
		ports int
		calls bool
	}{{12, false}, {1, false}, {12, true}, {1, true}} {
		ports := tc.ports
		t.Run(fmt.Sprintf("%d ports, calls let through %v", ports, tc.calls), func(t *testing.T) {
			t.Parallel()
			base := freeUDPRange(t, ports)
			ts := startServer(t, func(f *File) {
				in := Inbound{Type: InboundQUIC, Listen: fmt.Sprintf("127.0.0.1:%d", base), Address: fmt.Sprintf("127.0.0.1:%d", base), Obfs: "a password"}
				if ports > 1 {
					in.Ports = fmt.Sprintf("%d-%d", base+1, base+ports-1)
				}
				f.Inbounds = []Inbound{in}
			})
			n := newStoppingNet(t, base, ports, 40, tc.calls, 40*time.Millisecond)
			dest, body := payloadServer(t, 96<<10)
			link, _ := ts.UserLink("alice")
			p, _ := config.DecodeLink(link)
			c := withOptions(t, p.Chains[0], func(o map[string]any) {
				o["server"] = fmt.Sprintf("127.0.0.1:%d", n.base)
				if ports > 1 {
					o["ports"] = fmt.Sprintf("%d-%d", n.base+1, n.base+ports-1)
				}
			})
			limits := udpway.NewLimits(udpway.Learned{}, nil, nil)
			for run := range 2 {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{PortLimits: func() *udpway.Limits { return limits }}, c)
				cancel()
				if err != nil {
					t.Fatal(err)
				}
				knew := len(limits.Learned().Stops)
				for i := range 4 {
					began := time.Now()
					got, err := fetch(t, ch, dest.URL)
					if err != nil || !bytes.Equal(got, body) {
						t.Fatalf("run %d, page %d: %d bytes, %v", run, i, len(got), err)
					}
					if took := time.Since(began); took > 6*time.Second {
						t.Errorf("run %d, page %d took %v", run, i, took)
					} else {
						t.Logf("run %d, page %d took %v; learned %+v", run, i, took.Round(time.Millisecond), limits.Learned())
					}
				}
				ch.Close()
				l := limits.Learned()
				if tc.calls && (len(l.Stops) != 1 || !l.Proved || l.After != 0) {
					t.Errorf("run %d: learned %+v", run, l)
				}
				if !tc.calls && (len(l.Stops) == 0 || l.After < 5 || run == 1 && len(l.Stops) > knew+1) {
					t.Errorf("run %d: learned %+v, %d stops before it", run, l, knew)
				}
			}
			n.mu.Lock()
			defer n.mu.Unlock()
			if tc.calls && (len(n.packets) != 4 || len(n.stopped) != 1) || !tc.calls && len(n.packets) < 12 {
				t.Errorf("%d connections, %d stopped", len(n.packets), len(n.stopped))
			}
			t.Logf("%d connections, %d of them stopped", len(n.packets), len(n.stopped))
		})
	}
}
