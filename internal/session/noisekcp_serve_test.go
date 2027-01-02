// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/arq"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// clients is a server's link whose packets are the test's.
type clients struct {
	in   chan string // packets, each of the client its first byte names
	over chan struct{}
	once sync.Once

	mu     sync.Mutex
	drawn  map[string]transport.Source
	begins int
}

type clientName string

func (c clientName) Network() string { return "test" }
func (c clientName) String() string  { return string(c) }

func (c *clients) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case s := <-c.in:
		return copy(p, s[1:]), clientName(s[:1]), nil
	case <-c.over:
		return 0, nil, net.ErrClosed
	}
}

func (c *clients) DrawFor(a net.Addr, src transport.Source) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.drawn[a.String()] = src; src != nil {
		c.begins++
	}
}

func (c *clients) source(name string) (src transport.Source, begins int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.drawn[name], c.begins
}

func (c *clients) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *clients) Close() error                              { return nil }
func (c *clients) LocalAddr() net.Addr                       { return clientName("server") }
func (c *clients) SetDeadline(time.Time) error               { return nil }
func (c *clients) SetWriteDeadline(time.Time) error          { return nil }
func (c *clients) SetReadDeadline(time.Time) error {
	c.once.Do(func() { close(c.over) })
	return nil
}

// A packet of a connection that the server has none of begins one only where it is one of the
// first of it; what comes late of one that is over, as from a client that goes on with what it had
// at a server that began anew since, does not. And a client that begins another has that in the
// place of the one it had.
func TestWhatBeginsAConnectionOverDNS(t *testing.T) {
	priv, _, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c := &clients{in: make(chan string), over: make(chan struct{}), drawn: map[string]transport.Source{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Serve(ctx, c, ServerConfig{PrivateKey: priv, MTU: 500}, func(context.Context, net.Conn) {})
	}()
	packets := func(conv uint32, n int) (out []string) {
		k := arq.New(conv, 100, nil, nil)
		defer k.Close()
		// The beginning of a handshake that is never whole.
		k.Write(append([]byte{0, 200}, make([]byte, n*50-2)...))
		for range n {
			out = append(out, string(k.Next(74, true)))
		}
		return out
	}
	old, late := packets(7, 20), packets(8, 2)
	c.in <- "a" + old[15] // late, of one the server does not know
	c.in <- "b" + late[1] // the second came first
	c.in <- "b" + late[0]
	c.in <- "b" + late[0]
	c.in <- "b"
	if src, _ := c.source("a"); src != nil {
		t.Error("a packet of a connection that is over began one")
	}
	was, begins := c.source("b")
	if was == nil || begins != 1 {
		t.Errorf("%d connections began, not one", begins)
	}
	anew := packets(9, 1)
	c.in <- "b" + anew[0]
	c.in <- "b" + old[15]
	c.in <- "b"
	now, begins := c.source("b")
	if now == nil || now == was || begins != 2 {
		t.Errorf("the client that began anew has the connection it had; %d began", begins)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the server waits for clients that say nothing")
	}
	if src, _ := c.source("b"); src != nil {
		t.Error("a client's packets are still had from a connection that is over")
	}
}
