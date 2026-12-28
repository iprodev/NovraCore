// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// ownConns are the connections of a client of an HTTPS resolver that makes them itself
// (Options.DialWithin). To make one takes round trips, one to open it and one for its TLS,
// before the query's own; and a query has so long to be answered. Where a round trip takes
// seconds, one that was given up with the query that asked for it was never made, and no
// name was ever found. So each is made in a time of its own, for whoever asks meanwhile:
// they wait for it, each for as long as he may.
type ownConns struct {
	within time.Duration
	dial   func(ctx context.Context) (*http2.ClientConn, error)

	ctx    context.Context // done when the client is closed
	cancel context.CancelFunc

	mu  sync.Mutex
	now *ownConn              // the one that is asked over; nil for none
	all map[*ownConn]struct{} // those not closed yet
}

// ownConn is one of them.
type ownConn struct {
	ready chan struct{} // closed once h2 or err is set
	h2    *http2.ClientConn
	err   error

	// Under the ownConns' mu: how many ask over it, or wait for it; and what closes it
	// once none did for idleTimeout.
	asking int
	idle   *time.Timer
}

func newOwnConns(within time.Duration, dial func(context.Context) (*http2.ClientConn, error)) *ownConns {
	c := &ownConns{within: within, dial: dial, all: map[*ownConn]struct{}{}}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c
}

// usable reports whether something can be asked over it, or can once it is made.
func (o *ownConn) usable() bool {
	select {
	case <-o.ready:
		return o.err == nil && o.h2.CanTakeNewRequest()
	default:
		return true
	}
}

// take returns the connection to ask over, making another where there is none that can be
// asked over; leave gives it back.
func (c *ownConns) take() (*ownConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if c.now == nil || !c.now.usable() {
		c.now = c.makeLocked()
	}
	o := c.now
	o.asking++
	if o.idle != nil {
		o.idle.Stop()
		o.idle = nil
	}
	return o, nil
}

func (c *ownConns) leave(o *ownConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if o.asking--; o.asking == 0 {
		o.idle = time.AfterFunc(idleTimeout, func() { c.closeIdle(o) })
	}
}

func (c *ownConns) closeIdle(o *ownConn) {
	c.mu.Lock()
	idle := o.asking == 0
	if idle {
		delete(c.all, o)
		if c.now == o {
			c.now = nil
		}
	}
	c.mu.Unlock()
	if idle && o.h2 != nil {
		o.h2.Close()
	}
}

// makeLocked begins a connection. It is asked over as others are: by whoever makes it, until
// it is made.
func (c *ownConns) makeLocked() *ownConn {
	o := &ownConn{ready: make(chan struct{}), asking: 1}
	c.all[o] = struct{}{}
	go func() {
		defer c.leave(o)
		ctx, cancel := context.WithTimeout(c.ctx, c.within)
		defer cancel()
		h2, err := c.dial(ctx)
		c.mu.Lock()
		defer c.mu.Unlock()
		if err == nil && c.ctx.Err() != nil {
			go h2.Close()
			h2, err = nil, net.ErrClosed
		}
		o.h2, o.err = h2, err
		close(o.ready)
	}()
	return o
}

// prepare begins a connection now, in place of the one there is: what was asked over that
// is answered over it, if it still is.
func (c *ownConns) prepare() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() == nil {
		c.now = c.makeLocked()
	}
}

func (c *ownConns) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancel()
	for o := range c.all {
		if o.h2 != nil {
			go o.h2.Close() // it says so, and may wait for the line to take that
		}
	}
	clear(c.all)
}

// roundTrip asks over the connection there is, or the one that is made then. A query whose
// connection was lost with it on it goes once more, on another.
func (c *ownConns) roundTrip(req *http.Request) (*http.Response, error) {
	for again := false; ; again = true {
		o, err := c.take()
		if err != nil {
			return nil, err
		}
		resp, lost, err := o.roundTrip(req)
		c.leave(o)
		if !lost || again || req.Context().Err() != nil || req.GetBody == nil {
			return resp, err
		}
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		req = req.Clone(req.Context())
		req.Body = body
	}
}

// roundTrip asks over o, once it is made. lost: the connection was made, and is no more.
func (o *ownConn) roundTrip(req *http.Request) (resp *http.Response, lost bool, err error) {
	select {
	case <-o.ready:
	case <-req.Context().Done():
		return nil, false, req.Context().Err()
	}
	if o.err != nil {
		return nil, false, o.err
	}
	resp, err = o.h2.RoundTrip(req)
	return resp, err != nil && !o.h2.CanTakeNewRequest(), err
}
