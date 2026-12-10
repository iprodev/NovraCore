// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"log/slog"
	"sync"
	"time"
)

// maxConnections is the most connections the tunnel over HTTP/2 may
// spread its packets over.
const maxConnections = 8

// spreadPause is how long the connections after the first are opened
// apart, and spreadWatch how long one that was opened has to stay before
// the next is: an endpoint that keeps one session for a key ends the one
// before as the next opens, and then one is all there can be. Tests make
// them shorter.
var spreadPause, spreadWatch = time.Second, 3 * time.Second

// errAllLost is what several says once the last of its tunnels was lost.
var errAllLost = errors.New("every connection of the tunnel was lost")

// several is a tunnel over HTTP/2 made of several, each on a TCP
// connection of its own. One TCP connection takes every flow of a tunnel
// in order: a segment lost on the way holds all of them up until it is
// sent again, and a path that slows each connection down slows the whole
// tunnel. The packets of a flow go into one of the tunnels, chosen by the
// flow, so that they keep their order; what comes back through any of
// them is taken. A tunnel that is lost is left out, and its flows go into
// the others; the tunnel is lost when the last one is.
type several struct {
	log *slog.Logger
	in  chan []byte

	mu      sync.RWMutex
	tunnels []masqueTunnel
	cause   error
	// opening counts the tunnels being opened to join: while one is,
	// the last that was lost is not the end. An endpoint that keeps one
	// session for a key ends the one there is as the next is asked for,
	// before it is there.
	opening int

	lost     chan struct{} // closed when the last is lost, or on Close
	lostOnce sync.Once
	wg       sync.WaitGroup
}

func newSeveral(first masqueTunnel, log *slog.Logger) *several {
	s := &several{log: log, in: make(chan []byte, 256), lost: make(chan struct{})}
	s.add(first)
	return s
}

// add takes one more tunnel, and reports whether it did: not once the
// tunnel as a whole is lost, when the one given is closed.
func (s *several) add(t masqueTunnel) bool {
	if !s.begin() {
		t.Close()
		return false
	}
	return s.end(t)
}

// begin says that a tunnel is being opened to join, and reports whether
// one may: not once the whole is lost.
func (s *several) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over() {
		return false
	}
	s.opening++
	return true
}

// end takes the tunnel begin said was being opened, or nil for one that
// could not be, and reports whether it was taken. When none could, and
// every other is lost, the whole is.
func (s *several) end(t masqueTunnel) bool {
	s.mu.Lock()
	s.opening--
	if t != nil && !s.over() {
		s.tunnels = append(s.tunnels, t)
		s.wg.Add(1)
		s.mu.Unlock()
		go s.read(t)
		return true
	}
	empty := len(s.tunnels) == 0 && s.opening == 0 && !s.over()
	if empty && s.cause == nil {
		s.cause = errAllLost
	}
	s.mu.Unlock()
	if t != nil {
		t.Close()
	}
	if empty {
		s.lostOnce.Do(func() { close(s.lost) })
	}
	return false
}

// over reports whether the whole is lost, or closed.
func (s *several) over() bool {
	select {
	case <-s.lost:
		return true
	default:
		return false
	}
}

// count returns how many tunnels carry packets.
func (s *several) count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.tunnels)
}

// read hands what comes out of one tunnel on, until it is lost.
func (s *several) read(t masqueTunnel) {
	defer s.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-s.lost:
			cancel()
		case <-ctx.Done():
		}
	}()
	for {
		packet, err := t.Receive(ctx)
		if err != nil {
			s.drop(t, err)
			return
		}
		select {
		case s.in <- packet:
		case <-s.lost:
			return
		}
	}
}

// drop leaves a tunnel that was lost out; when it was the last, the
// whole is lost.
func (s *several) drop(t masqueTunnel, err error) {
	s.mu.Lock()
	for i, have := range s.tunnels {
		if have == t {
			s.tunnels = append(s.tunnels[:i:i], s.tunnels[i+1:]...)
			break
		}
	}
	left, opening := len(s.tunnels), s.opening
	if left == 0 && opening == 0 && s.cause == nil {
		s.cause = err
	}
	s.mu.Unlock()
	t.Close()
	switch {
	case s.over():
		// Closed.
	case left == 0 && opening == 0:
		s.lostOnce.Do(func() { close(s.lost) })
	case left == 0:
		s.log.Info("the tunnel's connection was lost as another opened; waiting for that one", "err", err)
	default:
		s.log.Info("one of the tunnel's connections was lost; its flows go into the others", "left", left, "err", err)
	}
}

// Send sends a packet into the tunnel its flow goes into.
func (s *several) Send(packet []byte) error {
	s.mu.RLock()
	n := len(s.tunnels)
	if n == 0 {
		s.mu.RUnlock()
		return errAllLost
	}
	t := s.tunnels[flowOf(packet)%uint32(n)]
	s.mu.RUnlock()
	return t.Send(packet)
}

// Receive returns the next packet out of any of the tunnels.
func (s *several) Receive(ctx context.Context) ([]byte, error) {
	select {
	case packet := <-s.in:
		return packet, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.lost:
	}
	// What came before the end is not left behind.
	select {
	case packet := <-s.in:
		return packet, nil
	default:
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cause != nil {
		return nil, s.cause
	}
	return nil, errAllLost
}

// Close closes every tunnel.
func (s *several) Close() error {
	s.mu.Lock()
	tunnels := s.tunnels
	s.tunnels = nil
	if s.cause == nil {
		s.cause = errAllLost
	}
	s.mu.Unlock()
	s.lostOnce.Do(func() { close(s.lost) })
	for _, t := range tunnels {
		t.Close()
	}
	s.wg.Wait()
	return nil
}

// flowOf returns a number for the flow an IP packet is of: its addresses,
// its protocol and, for TCP and UDP, its ports. Anything it cannot read is
// of flow 0.
func flowOf(packet []byte) uint32 {
	h := fnv.New32a()
	var proto byte
	var rest []byte
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		ihl := int(packet[0]&0x0f) * 4
		if ihl < 20 || len(packet) < ihl {
			return 0
		}
		proto = packet[9]
		h.Write(packet[12:20])
		// A fragment after the first has no ports: it is of the flow
		// of its addresses alone.
		if binary.BigEndian.Uint16(packet[6:8])&0x1fff == 0 {
			rest = packet[ihl:]
		}
	case len(packet) >= 40 && packet[0]>>4 == 6:
		proto = packet[6]
		h.Write(packet[8:40])
		rest = packet[40:]
	default:
		return 0
	}
	h.Write([]byte{proto})
	if (proto == 6 || proto == 17) && len(rest) >= 4 {
		h.Write(rest[:4])
	}
	return h.Sum32()
}

// spread opens the tunnels after the first of s, one at a time, until
// there are n or the stage is done. It stops when one cannot be opened,
// and when the endpoint ends one as another opens: it keeps one session
// for a key, and the rest would only take each other's place.
func (m *warpMASQUE) spread(s *several, n int) {
	defer m.wg.Done()
	for s.count() < n {
		select {
		case <-time.After(spreadPause):
		case <-m.ctx.Done():
			return
		case <-s.lost:
			return
		}
		before := s.count()
		if !s.begin() {
			return
		}
		t, err := m.open(m.ctx)
		if err != nil {
			s.end(nil)
			if m.ctx.Err() == nil {
				m.log.Info("one more connection for the tunnel could not be opened: staying with the ones there are", "connections", before, "err", err)
			}
			return
		}
		if !s.end(t) {
			return
		}
		select {
		case <-time.After(spreadWatch):
		case <-m.ctx.Done():
			return
		case <-s.lost:
			return
		}
		if now := s.count(); now <= before {
			// Not tried again for as long as the stage lives.
			m.single.Store(true)
			m.log.Warn("the endpoint ended a connection of the tunnel as another opened: it keeps one at a time for the key, so the tunnel stays on one", "connections", now)
			return
		}
		m.log.Info("the tunnel spreads its flows over one more connection", "connections", s.count(), "of", n)
	}
}
