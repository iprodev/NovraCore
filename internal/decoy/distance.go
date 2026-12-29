// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"cmp"
	"context"
	"errors"
	"net"
	"slices"
	"syscall"
	"time"
)

const (
	// A round of connections, begun all at once, is given roundLeast, or two round
	// trips and roundOver where that is longer, and roundMost at the most.
	roundLeast = 500 * time.Millisecond
	roundOver  = 100 * time.Millisecond
	roundMost  = 2500 * time.Millisecond
	// farthest is as many routers as there are taken to be at the most.
	farthest = 30
	// roundsLost is after how many rounds in a row in which none was made of those
	// that are enough it is given up.
	roundsLost = 3
)

// steps are the routers the first round's connections go through.
var steps = []int{4, 8, 12, 16, 20, 24}

// errTooFar: no connection was made, through however many routers.
var errTooFar = errors.New("decoy: how far the server is could not be told")

// reach makes a connection to a server that goes through ttl routers at the most.
type reach func(ctx context.Context, ttl int) (net.Conn, error)

// before is what is done to a socket before it is connected, as a net.Dialer's ControlContext.
type before func(ctx context.Context, network, address string, c syscall.RawConn) error

// reachOf is how d makes one to addr. What d does to its sockets itself is done first,
// wherever it has it: a dialer with a ControlContext, as the engine's own is, is not asked for
// its Control.
func reachOf(d *net.Dialer, network, addr string) reach {
	own := before(d.ControlContext)
	if control := d.Control; own == nil && control != nil {
		own = func(_ context.Context, network, address string, c syscall.RawConn) error {
			return control(network, address, c)
		}
	}
	return func(ctx context.Context, ttl int) (net.Conn, error) {
		goes := *d
		goes.ControlContext = goesThrough(ttl, own)
		return goes.DialContext(ctx, network, addr)
	}
}

// fate is what became of a connection in its round.
type fate int

const (
	silent fate = iota // nothing came of it
	told               // a router said that it ended there
	made
)

// rounds are the connections that one measuring makes.
type rounds struct {
	dial reach
	// trip is how long a round trip to the server takes, 0 if that is not known:
	// as was measured before, or as the last round had it, if that was longer.
	trip time.Duration
	// lost is how many rounds there were in a row in which none was made.
	lost int
}

// round begins a connection through each of ttls, the fewest first, and says what
// became of them; none is used. It waits for as long as one may take, and not for
// the first alone: with one that is made late, or is lost, the server would be
// taken to be farther than it is. It ends sooner only where nothing can change it:
// the routers told of all that go through fewer than the first that was made. After
// one that came to nothing the next is given twice as long. One that ctx ends says
// nothing: what was not made may have been.
func (r *rounds) round(ctx context.Context, ttls ...int) ([]fate, error) {
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	lasts := func() time.Duration { return min(max(roundLeast, 2*r.trip+roundOver)<<r.lost, roundMost) }
	began := time.Now()
	type end struct {
		i int
		fate
	}
	ends := make(chan end, len(ttls))
	for i, ttl := range ttls {
		go func() {
			c, err := r.dial(ctx, ttl)
			switch {
			case errors.Is(err, syscall.EHOSTUNREACH):
				ends <- end{i, told}
				return
			case err != nil:
				ends <- end{i, silent}
				return
			}
			if tcp, ok := c.(*net.TCPConn); ok {
				tcp.SetLinger(0)
			}
			c.Close()
			ends <- end{i, made}
		}()
	}
	out := make([]fate, len(ttls))
	over := time.NewTimer(lasts())
	defer over.Stop()
	r.lost++ // until one is made
	for range ttls {
		select {
		case e := <-ends:
			if out[e.i] = e.fate; e.fate == made && r.lost > 0 {
				r.lost, r.trip = 0, max(r.trip, time.Since(began))
				over.Reset(time.Until(began.Add(lasts())))
			}
			if first := slices.IndexFunc(out, func(f fate) bool { return f != told }); first >= 0 && out[first] == made {
				return out, nil
			}
		case <-over.C:
			return out, nil
		case <-parent.Done():
			return nil, parent.Err()
		}
	}
	return out, parent.Err()
}

// distance counts the routers to the server, by the fewest that a connection to it
// goes through: in steps first; and then twice through each number from the last step
// that was not enough to the first that was, that one once more. One that is enough
// after all, what was sent through it before having been lost, has the step below it
// looked at too. trip is as in rounds.
func (dial reach) distance(ctx context.Context, trip time.Duration) (int, error) {
	r := rounds{dial: dial, trip: trip}
	// fewest is through how few of ttls one was made, 0 if none was, and what became
	// of all of them.
	fewest := func(ttls []int) (int, []fate, error) {
		fates, err := r.round(ctx, ttls...)
		if i := slices.Index(fates, made); i >= 0 {
			return ttls[i], fates, err
		}
		return 0, fates, err
	}
	upto, fates, err := fewest(steps)
	if upto == 0 && err == nil {
		// It is farther, or all of them were lost, as together as they went.
		var again []int
		for i, f := range fates {
			if f != told {
				again = append(again, steps[i])
			}
		}
		upto, _, err = fewest(append(again, farthest))
	}
	for upto > 0 && err == nil && r.lost < roundsLost {
		from := 1
		for _, s := range steps {
			if s < upto {
				from = s
			}
		}
		// A decoy that goes too far by two arrives. On a line that loses three packets in a
		// hundred two next to each other of those between are lost once in some 300 times,
		// and so is the last step, twice: that and all between are asked twice here.
		var ttls []int
		for ttl := from; ttl <= upto; ttl++ {
			if ttls = append(ttls, ttl); ttl < upto {
				ttls = append(ttls, ttl)
			}
		}
		var far int
		switch far, _, err = fewest(ttls); {
		case err != nil || far == 0: // once more, if there is time
		case far > from || from == 1:
			return far, nil
		default:
			upto = from
		}
	}
	return 0, cmp.Or(err, errTooFar)
}

// asFar reports whether the server is as far away as another, that is far routers
// away and to which decoys go through ttl: by three connections, two that go as far
// as a decoy would, of which none is made, and one that goes a router farther than
// the other server is, and is.
func (dial reach) asFar(ctx context.Context, trip time.Duration, far, ttl int) bool {
	r := rounds{dial: dial, trip: trip}
	f, err := r.round(ctx, ttl, ttl, far+1)
	return err == nil && f[0] != made && f[1] != made && f[2] == made
}
