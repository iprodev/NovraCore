// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"net/netip"
	"sync"
	"time"
)

const (
	// waysFor is how long the way of a QUIC connection is remembered after its flow
	// was over: longer than browsers keep one that nothing goes through.
	waysFor = 5 * time.Minute
	// mostWays is how many ways of flows that are over are kept of one device, and
	// mostWaysOfAll of all together, those of open flows included: some 10 MB.
	mostWays      = 1024
	mostWaysOfAll = 65536
	// sweepAgain is how long at least lies between two looks through all of them.
	sweepAgain = 10 * time.Second
)

// GoesOnWithQUIC reports whether d, the first datagram of a flow, can be one of a QUIC
// connection that began in another flow: it has a short header (RFC 9000, 17.3.1),
// which gives no name.
func GoesOnWithQUIC(d []byte) bool {
	return len(d) > 0 && d[0]&0xc0 == 0x40 && DatagramProtocol(d) == ""
}

// Ways remembers which way the QUIC connections of a device take (W says which), by the
// address and port they go to. A connection can go on in another flow than it began in:
// from another port of its application, where the line got worse, or after a pause in
// which its flow was given up. Such a flow has to go the same way, and gives no name to
// decide by. The zero value is ready.
type Ways[W comparable] struct {
	// Now is the time; time.Now if nil.
	Now func() time.Time

	mu    sync.Mutex
	of    map[string]*deviceWays[W]
	kept  int
	swept time.Time
}

// deviceWays are the ways of one device; n is how many they are together.
type deviceWays[W comparable] struct {
	to map[netip.AddrPort][]*taken[W]
	n  int
}

// taken is a way that flows to an address and port took: how many of them are open,
// and until when it is remembered where none is.
type taken[W comparable] struct {
	way   W
	open  int
	until time.Time
}

// Took notes that a flow of device to dst goes way. over is to be called when the flow
// is over.
func (w *Ways[W]) Took(device string, dst netip.AddrPort, way W) (over func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	if now.Sub(w.swept) > waysFor/2 {
		w.sweep(now)
	}
	d := w.of[device]
	var t *taken[W]
	if d != nil {
		for _, known := range d.to[dst] {
			if known.way == way {
				t = known
			}
		}
	}
	if t == nil {
		if w.full(device) && now.Sub(w.swept) > sweepAgain {
			w.sweep(now)
		}
		if w.full(device) {
			w.oldest(device)
		}
		if w.kept >= mostWaysOfAll {
			return func() {}
		}
		if d = w.of[device]; d == nil {
			if w.of == nil {
				w.of = map[string]*deviceWays[W]{}
			}
			d = &deviceWays[W]{to: map[netip.AddrPort][]*taken[W]{}}
			w.of[device] = d
		}
		t = &taken[W]{way: way}
		d.to[dst] = append(d.to[dst], t)
		d.n++
		w.kept++
	}
	t.open++
	return sync.OnceFunc(func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		t.open--
		t.until = w.now().Add(waysFor)
	})
}

// Of returns the way that device's flows to dst take, or took a short while ago, and how
// many different ones there are: way says something only where that is one.
func (w *Ways[W]) Of(device string, dst netip.AddrPort) (way W, different int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	d := w.of[device]
	if d == nil {
		return way, 0
	}
	now := w.now()
	for _, t := range d.to[dst] {
		if t.open > 0 || now.Before(t.until) {
			way = t.way
			different++
		}
	}
	return way, different
}

func (w *Ways[W]) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// full reports whether nothing more is kept of a device but in place of something.
// Called with w.mu held, as those below.
func (w *Ways[W]) full(device string) bool {
	d := w.of[device]
	return d != nil && d.n >= mostWays || w.kept >= mostWaysOfAll
}

// sweep forgets what is over.
func (w *Ways[W]) sweep(now time.Time) {
	w.swept = now
	for device, d := range w.of {
		for dst, all := range d.to {
			for i := 0; i < len(all); {
				if all[i].open == 0 && !now.Before(all[i].until) {
					all = w.forget(device, dst, i)
				} else {
					i++
				}
			}
		}
	}
}

// oldest forgets the way of a device's that was over first, to make room for another.
func (w *Ways[W]) oldest(device string) {
	d := w.of[device]
	if d == nil {
		return
	}
	var at netip.AddrPort
	first := -1
	var until time.Time
	for dst, all := range d.to {
		for i, t := range all {
			if t.open == 0 && (first < 0 || t.until.Before(until)) {
				at, first, until = dst, i, t.until
			}
		}
	}
	if first >= 0 {
		w.forget(device, at, first)
	}
}

// forget drops one way of a device's to dst, and returns those that are left there.
func (w *Ways[W]) forget(device string, dst netip.AddrPort, i int) []*taken[W] {
	d := w.of[device]
	all := d.to[dst]
	last := len(all) - 1
	all[i], all[last] = all[last], nil
	all = all[:last]
	d.n--
	w.kept--
	if len(all) > 0 {
		d.to[dst] = all
		return all
	}
	if delete(d.to, dst); len(d.to) == 0 {
		delete(w.of, device)
	}
	return nil
}
