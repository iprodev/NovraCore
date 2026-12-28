// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"errors"
	"net"
	"sync"

	utls "github.com/refraction-networking/utls"
)

// Tickets keeps what servers gave to go on with a TLS session by (RFC 8446, section 2.2),
// as a browser does: the next connection to the same place says one, and the server's
// answer to it has no certificate, which is what most of the packets of a handshake are of.
//
// They are kept in memory alone. One goes with one connection, as whoever watches could
// tell two that say the same to be of one device; but where there is only one left it goes
// with others too.
type Tickets struct {
	mu sync.Mutex
	of map[string][]*utls.ClientSessionState // the newest last
}

const (
	// ticketsMost is how many are kept of one place, and placesMost of how many places.
	ticketsMost = 24
	placesMost  = 64
)

// At is the tickets of one place, by a name of the caller's for it: servers of one name at
// different addresses do not take each other's, as each of a CDN's sites has keys of its
// own. It is for one connection.
func (t *Tickets) At(place string) *TicketsAt {
	if t == nil {
		return nil
	}
	return &TicketsAt{all: t, place: place}
}

// Len is how many there are of a place.
func (t *Tickets) Len(place string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.of[place])
}

// TicketsAt is the tickets of one place, as one connection takes one and gets others.
type TicketsAt struct {
	all   *Tickets
	place string

	// said is the one that went with the connection.
	said *utls.ClientSessionState
}

var _ utls.ClientSessionCache = (*TicketsAt)(nil)

// Get implements utls.ClientSessionCache: the newest, which is not to go with another
// connection unless it is the only one. The library's own name for the place is not used.
func (a *TicketsAt) Get(string) (*utls.ClientSessionState, bool) {
	a.all.mu.Lock()
	defer a.all.mu.Unlock()
	of := a.all.of[a.place]
	if len(of) == 0 {
		return nil, false
	}
	a.said = of[len(of)-1]
	if len(of) > 1 {
		a.all.of[a.place] = of[:len(of)-1]
	}
	return a.said, true
}

// Put implements utls.ClientSessionCache: one that the server gave. That there is to be none
// any more, which the library says with nil whenever a handshake came to nothing, is for
// failed and went to say, which know why.
func (a *TicketsAt) Put(_ string, one *utls.ClientSessionState) {
	if one == nil {
		return
	}
	a.all.mu.Lock()
	defer a.all.mu.Unlock()
	if a.all.of == nil {
		a.all.of = map[string][]*utls.ClientSessionState{}
	}
	if _, known := a.all.of[a.place]; !known && len(a.all.of) >= placesMost {
		for place := range a.all.of { // any: it costs whoever goes there a certificate
			delete(a.all.of, place)
			break
		}
	}
	of := append(a.all.of[a.place], one)
	a.all.of[a.place] = of[max(0, len(of)-ticketsMost):]
}

// went is told how the handshake went that said one, if it did: where the server did not
// go by it, it will not by the others of its age either.
func (a *TicketsAt) went(resumed bool) {
	if a == nil || a.said == nil || resumed {
		return
	}
	a.all.mu.Lock()
	defer a.all.mu.Unlock()
	a.leaveLocked()
}

// failed is told that the handshake came to nothing, with err. It may be that the server does
// not take what it gave, so the next begins without. But one that was given up here, as those
// on their way are when the way they are for ends, says nothing of the tickets.
func (a *TicketsAt) failed(ctx context.Context, err error) {
	if a == nil || a.said == nil || errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, net.ErrClosed) {
		return
	}
	a.all.mu.Lock()
	defer a.all.mu.Unlock()
	a.leaveLocked()
}

// leaveLocked drops all there are of the place. Under the mu of all.
func (a *TicketsAt) leaveLocked() { delete(a.all.of, a.place) }
