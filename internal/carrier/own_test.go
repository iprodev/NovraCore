// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// farDial reaches a resolver as through a slow tunnel: a stream takes so long to open, and
// counts and keeps those it opened.
type farDial struct {
	mu     sync.Mutex
	takes  time.Duration
	opened []net.Conn
	begun  atomic.Int32
}

func (d *farDial) dial(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	d.begun.Add(1)
	d.mu.Lock()
	takes := d.takes
	d.mu.Unlock()
	select {
	case <-time.After(takes):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var plain net.Dialer
	c, err := plain.DialContext(ctx, "tcp", addr.String())
	if err == nil {
		d.mu.Lock()
		d.opened = append(d.opened, c)
		d.mu.Unlock()
	}
	return c, err
}

func (d *farDial) take(takes time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.takes = takes
}

// cut closes what was opened, as a tunnel that goes away does.
func (d *farDial) cut() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.opened {
		c.Close()
	}
	d.opened = nil
}

func askWithin(c Client, d time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	at := time.Now()
	_, _, err := c.Exchange(ctx, namedQuery("far.t.example.com.", 7))
	return time.Since(at), err
}

// A connection to a resolver that takes longer to make than a query may wait is made all the
// same, once, for all that ask: the query is told in time that there was no answer, and the
// next is answered. One that is given up with its query is never made.
func TestAConnectionIsMadeInATimeOfItsOwn(t *testing.T) {
	r := newHTTPSResolver(t, 0)
	far := &farDial{takes: 400 * time.Millisecond}
	c := NewClient(r.endpoint("example.com", "/dns-query?key=1"), Options{Roots: r.roots(), Dial: far.dial, DialWithin: 10 * time.Second})
	defer c.Close()
	if took, err := askWithin(c, 100*time.Millisecond); !errors.Is(err, ErrNoAnswer) || took > 300*time.Millisecond {
		t.Errorf("a query with less time than the connection takes: %v after %v, want ErrNoAnswer after 100 ms", err, took)
	}
	var all sync.WaitGroup
	for range 40 {
		all.Go(func() {
			if _, err := askWithin(c, 5*time.Second); err != nil {
				t.Errorf("a query while the connection is made: %v", err)
			}
		})
	}
	all.Wait()
	if n := far.begun.Load(); n != 1 {
		t.Errorf("%d connections were begun, want 1", n)
	}

	// As it was, and is for the resolvers that carry a way.
	far = &farDial{takes: 400 * time.Millisecond}
	short := NewClient(r.endpoint("example.com", "/dns-query?key=1"), Options{Roots: r.roots(), Dial: far.dial})
	defer short.Close()
	for range 3 {
		if _, err := askWithin(short, 100*time.Millisecond); !errors.Is(err, ErrNoAnswer) {
			t.Errorf("without a time of its own: %v, want ErrNoAnswer", err)
		}
	}
	far.mu.Lock()
	defer far.mu.Unlock()
	if len(far.opened) != 0 {
		t.Errorf("without a time of its own %d connections were made", len(far.opened))
	}
}

// One that cannot be made is told to all that wait for it, at once, and the next query has
// another made.
func TestAConnectionThatCannotBeMadeIsTold(t *testing.T) {
	r := newHTTPSResolver(t, 0)
	var fails atomic.Bool
	fails.Store(true)
	far := &farDial{}
	down := errors.New("nothing reaches it")
	c := NewClient(r.endpoint("example.com", "/dns-query?key=1"), Options{Roots: r.roots(), DialWithin: 10 * time.Second, Dial: func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
		if fails.Load() {
			return nil, down
		}
		return far.dial(ctx, addr)
	}})
	defer c.Close()
	if took, err := askWithin(c, 5*time.Second); !errors.Is(err, down) || took > time.Second {
		t.Errorf("%v after %v, want %v at once", err, took, down)
	}
	fails.Store(false)
	if _, err := askWithin(c, 5*time.Second); err != nil {
		t.Errorf("once it can be reached: %v", err)
	}
}

// It is made as soon as that is asked for, before the first name, and made anew where it is
// asked for again: what it went through is another. A query whose connection is lost with it
// on it is asked again over another.
func TestAConnectionIsPrepared(t *testing.T) {
	r := newHTTPSResolver(t, 0)
	far := &farDial{takes: 300 * time.Millisecond}
	c := NewClient(r.endpoint("example.com", "/dns-query?key=1"), Options{Roots: r.roots(), Dial: far.dial, DialWithin: 10 * time.Second})
	defer c.Close()
	Prepare(c)
	time.Sleep(600 * time.Millisecond)
	if took, err := askWithin(c, 5*time.Second); err != nil || took > 250*time.Millisecond {
		t.Errorf("the first query of a client that was prepared: %v after %v", err, took)
	}
	far.take(0)
	far.cut()
	if _, err := askWithin(c, 5*time.Second); err != nil {
		t.Errorf("a query over a connection that was lost: %v", err)
	}
	before := far.begun.Load()
	Prepare(c)
	time.Sleep(200 * time.Millisecond)
	if _, err := askWithin(c, 5*time.Second); err != nil || far.begun.Load() != before+1 {
		t.Errorf("prepared again: %v, %d connections more, want 1", err, far.begun.Load()-before)
	}

	Prepare(NewClient(r.endpoint("example.com", "/dns-query?key=1"), Options{Roots: r.roots(), Dial: far.dial}))
	if far.begun.Load() != before+1 {
		t.Error("a client whose connections last no longer than a query had one made")
	}
	c.Close()
	Prepare(c)
	if _, err := askWithin(c, time.Second); !errors.Is(err, net.ErrClosed) || far.begun.Load() != before+1 {
		t.Errorf("a client that is closed: %v, want %v", err, net.ErrClosed)
	}
}

// A connection that nothing is asked over is closed after a while.
func TestAConnectionThatIsIdleIsClosed(t *testing.T) {
	r := newHTTPSResolver(t, 0)
	far := &farDial{}
	c := NewClient(r.endpoint("example.com", "/dns-query?key=1"), Options{Roots: r.roots(), Dial: far.dial, DialWithin: 10 * time.Second})
	defer c.Close()
	if _, err := askWithin(c, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	own := c.(*httpsClient).own
	own.mu.Lock()
	o := own.now
	waits := o.idle != nil
	own.mu.Unlock()
	if !waits {
		t.Fatal("nothing is to close it")
	}
	own.closeIdle(o)
	own.mu.Lock()
	left := len(own.all)
	own.mu.Unlock()
	if left != 0 || o.usable() {
		t.Errorf("%d connections are left", left)
	}
	if _, err := askWithin(c, 5*time.Second); err != nil {
		t.Errorf("a query after that: %v", err)
	}
}
