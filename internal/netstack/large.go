// SPDX-License-Identifier: AGPL-3.0-or-later

package netstack

import (
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const (
	// trialTime is how long the acknowledgement of a large packet is waited
	// for. It comes from the same machine, within a millisecond.
	trialTime = time.Second
	// trials is how many large packets may be lost, or go unacknowledged,
	// before no more are sent, and trialRest how long after one of them the
	// next is: each costs its connection a retransmission, a fifth of a
	// second.
	trials    = 3
	trialRest = 10 * time.Second
	// refusedRest is how long none is sent after the outlet refused one.
	// Some phones have at times no piece of memory of that size, and the
	// next minute they may.
	refusedRest = time.Minute
)

// largePackets decides whether packets of TCP over the MTU go to an outlet that
// says it takes them. That one is taken does not say that it arrives, so the
// first go one at a time, each waited for, and what else is large is cut up
// meanwhile; once one was acknowledged, all go. Whatever goes wrong, all that is
// lost is what cutting costs.
type largePackets struct {
	limit int // the largest the outlet takes; 0 for none over the MTU
	log   *slog.Logger

	proven  atomic.Bool // one was acknowledged
	over    atomic.Bool // no more are sent
	waiting atomic.Bool // one is waited for

	mu     sync.Mutex
	of     connection // the one waited for
	end    uint32     // the sequence number after its data
	sent   time.Time
	lost   int       // how many were
	rest   time.Time // none is sent until then
	warned bool
}

// may reports whether p, whose TCP begins at at, may go out as it is.
func (l *largePackets) may(p []byte, at int) bool {
	if len(p) > l.limit || l.over.Load() {
		return false
	}
	if l.proven.Load() {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.waiting.Load() {
		if now.Sub(l.sent) >= trialTime {
			l.fail(now, "went unacknowledged")
		}
		return false
	}
	if now.Before(l.rest) {
		return false
	}
	l.of, l.end, l.sent = connectionOf(p, at), dataEnd(p, at), now
	l.waiting.Store(true)
	return true
}

// sending looks at a packet of TCP on its way out: data of the large packet
// that is waited for, sent again, means that it did not arrive.
func (l *largePackets) sending(p []byte, at int) {
	if !l.waiting.Load() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.waiting.Load() && int32(header.TCP(p[at:]).SequenceNumber()-l.end) < 0 && connectionOf(p, at) == l.of {
		l.fail(time.Now(), "was lost")
	}
}

// heard looks at a packet of TCP from an application, for the acknowledgement of
// the large packet that is waited for.
func (l *largePackets) heard(p []byte, at int) {
	if !l.waiting.Load() || len(p) < at+header.TCPMinimumSize {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	tcp := header.TCP(p[at:])
	if l.waiting.Load() && tcp.Flags().Contains(header.TCPFlagAck) && int32(tcp.AckNumber()-l.end) >= 0 && connectionOf(p, at) == l.of.back() {
		l.waiting.Store(false)
		l.proven.Store(true)
	}
}

// tooBig looks at a packet from the applications' side that is not of TCP. The
// kernel says of a packet that it was too big when it had to hand it on, to
// another machine that this one lets through its tunnel: large packets are for
// this machine alone, and there are to be none then.
func (l *largePackets) tooBig(p []byte) {
	if l.limit == 0 || l.over.Load() {
		return
	}
	var icmp []byte
	switch {
	case p[0]>>4 == 4 && len(p) >= header.IPv4MinimumSize && p[9] == uint8(header.ICMPv4ProtocolNumber):
		icmp = p[min(int(p[0]&15)*4, len(p)):]
		if len(icmp) < 2 || icmp[0] != uint8(header.ICMPv4DstUnreachable) || icmp[1] != uint8(header.ICMPv4FragmentationNeeded) {
			return
		}
	case p[0]>>4 == 6 && len(p) > header.IPv6MinimumSize && p[6] == uint8(header.ICMPv6ProtocolNumber):
		if p[header.IPv6MinimumSize] != uint8(header.ICMPv6PacketTooBig) {
			return
		}
	default:
		return
	}
	l.giveUp("a packet was too big to be handed on")
}

// refused is told that the outlet did not take a large packet, and why.
func (l *largePackets) refused(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.waiting.Store(false)
	l.proven.Store(false)
	l.rest = time.Now().Add(refusedRest)
	if !l.warned {
		l.warned = true
		l.log.Info("the tunnel device did not take a large packet: they are cut up for a while", "err", err)
	}
}

// fail ends the wait for a large packet that did not arrive.
func (l *largePackets) fail(now time.Time, how string) {
	l.waiting.Store(false)
	l.rest = now.Add(trialRest)
	if l.lost++; l.lost >= trials {
		l.giveUp("one " + how + ", as those before it")
	}
}

func (l *largePackets) giveUp(why string) {
	if !l.over.Swap(true) {
		l.log.Info("no more large packets are written to the tunnel device", "why", why)
	}
}

// dataEnd returns the sequence number after the data of p, whose TCP begins at
// at.
func dataEnd(p []byte, at int) uint32 {
	tcp := header.TCP(p[at:])
	return tcp.SequenceNumber() + uint32(len(p)-at-int(tcp.DataOffset()))
}
