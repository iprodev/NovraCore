// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/sockmark"
)

// Whoever runs the engine tells it each time the system says something of the network
// (Check), and a phone's says something many times for each change: that there is one, what
// it can do, which addresses the device has on it. What the device is on is looked at each
// time, and whether it is another network than before is told by that alone. The log has one
// line for each change, which says of a network that is not a mobile one no more than that;
// and a round of connecting in which no way connected yet is left for the next.

// lookAgain is how long after such news the network is looked at once more: what the system
// answers may lag behind what it tells.
var lookAgain = 500 * time.Millisecond

// netLook is the network the device is on: its name (Config.Network), and the addresses the
// device has there, over IPv6 the network's part of it. Nothing is sent to see them.
type netLook struct {
	name string
	v4   netip.Addr
	v6   netip.Prefix
}

// none reports whether the device is on no network.
func (l netLook) none() bool { return !l.v4.IsValid() && !l.v6.IsValid() }

// another reports whether o is another network than l: not where one address came to the
// other, or went, as they do one after another.
func (l netLook) another(o netLook) bool {
	four, six := l.v4.IsValid() && o.v4.IsValid(), l.v6.IsValid() && o.v6.IsValid()
	return operatorOf(l.name) != operatorOf(o.name) || four && l.v4 != o.v4 || six && l.v6 != o.v6 || !four && !six
}

// says is what the log says of it.
func (l netLook) says() []any {
	return append(saysOn(l.name), "ipv4", l.v4.IsValid(), "ipv6", l.v6.IsValid())
}

// saysOn is what the log says of a network by its name: of a mobile one which operator's it
// is, and of any other neither name nor address.
func saysOn(network string) []any {
	if op := operatorOf(network); op != "" {
		return []any{"on", "mobile", "operator", op}
	}
	return []any{"on", "Wi-Fi or cable"}
}

// netLooks is what was last seen of the network, and that it was another than before, or was
// back after there was none.
type netLooks struct {
	mu   sync.Mutex
	last netLook // but for none
	gone bool    // there is none now
	said bool    // and the log says so
	// changes is how often it was another, and turned is closed the next time it is.
	changes int
	turned  chan struct{}
}

// look sees what network the device is on, and has the log say so where that has changed.
func (e *Engine) look() {
	n := &e.looks
	n.mu.Lock()
	defer n.mu.Unlock()
	l := e.seesNetwork()
	switch {
	case l.none():
		if n.gone && !n.said {
			e.log.Info("the device is on no network")
			n.said = true
		}
		n.gone = true
		return
	case n.last.none() && !n.gone:
		e.log.Info("the network the device is on", l.says()...)
	case n.gone || n.last.another(l):
		e.log.Info("the device is on another network, or on one again", l.says()...)
		n.changes++
		if n.turned != nil {
			close(n.turned)
			n.turned = nil
		}
		e.unsilent()
	case n.last.v4.IsValid() != l.v4.IsValid() || n.last.v6.IsValid() != l.v6.IsValid():
		e.log.Info("the network the device is on gives it other addresses", l.says()...)
	}
	n.gone, n.said, n.last = false, false, l
}

// looksAgain looks at the network now, and once more a moment later.
func (e *Engine) looksAgain() {
	e.look()
	select {
	case <-time.After(lookAgain):
		e.look()
	case <-e.stopped:
	}
}

// nextNetwork is closed once the device is on another network than now, and changes is how
// often it was so far.
func (e *Engine) nextNetwork() (turned <-chan struct{}, changes int) {
	n := &e.looks
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.turned == nil {
		n.turned = make(chan struct{})
	}
	return n.turned, n.changes
}

// seesNetwork is what network the device is on now.
func (e *Engine) seesNetwork() netLook {
	if e.cfg.look != nil {
		return e.cfg.look()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var l netLook
	if e.cfg.Network != nil {
		l.name = e.cfg.Network()
	}
	if a := sockmark.From(ctx, "udp4"); a.Is4() {
		l.v4 = a
	}
	if a := sockmark.From(ctx, "udp6"); sockmark.Global6(a) {
		l.v6, _ = a.Prefix(64)
	}
	return l
}

// beginRound begins a round of connecting on the network the device is on now. Its context,
// which done ends, ends as well once the device is on another, unless a way connected.
func (e *Engine) beginRound(ctx context.Context) (now *round, _ context.Context, done func()) {
	e.look()
	turned, changes := e.nextNetwork()
	now = newRound()
	now.changes = changes
	if e.cfg.Network != nil {
		now.network = e.cfg.Network()
	}
	ctx, stop := context.WithCancel(ctx)
	go func() {
		select {
		case <-turned:
			if now.leave() {
				stop()
			}
		case <-ctx.Done():
		}
	}()
	return now, ctx, stop
}

// leave notes that the device is on another network now, for which the round is to be left,
// and reports whether it is: not once a way connected.
func (r *round) leave() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.left = r.left || len(r.tries) == 0
	return r.left
}

// wasLeft reports whether it is left so.
func (r *round) wasLeft() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.left
}
