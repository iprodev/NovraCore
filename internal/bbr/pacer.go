// SPDX-License-Identifier: AGPL-3.0-or-later

package bbr

import "time"

const (
	// atOnce is what may leave in one go after a while in which nothing did, as
	// the time it would have taken at the pace, and in packets at the least. A
	// timer that comes late is made up for with it.
	atOnce        = 5 * time.Millisecond
	atOncePackets = 4
	// apart is how long there is between two times that packets leave: at a pace
	// of many in that time several leave together, whatever is acknowledged
	// meanwhile, for each time costs the processor more than the packets do.
	apart = time.Millisecond
)

// pacer spreads packets out in time.
type pacer struct {
	left float64 // bytes that might have left at the time at, and did not
	at   time.Duration
}

func (p *pacer) most(rate, packet float64) float64 {
	return max(rate*atOnce.Seconds(), atOncePackets*packet)
}

// budget is how many bytes may leave now.
func (p *pacer) budget(now time.Duration, rate, packet float64) float64 {
	most := p.most(rate, packet)
	if p.at == 0 {
		return most
	}
	return min(p.left+rate*max(0, now-p.at).Seconds(), most)
}

// may reports whether a full packet may leave now: with those that leave now, or
// apart after the last.
func (p *pacer) may(now time.Duration, rate, packet float64) bool {
	return (now == p.at || now-p.at >= apart) && p.budget(now, rate, packet) >= packet
}

func (p *pacer) sent(now time.Duration, rate, packet, size float64) {
	p.left = max(0, p.budget(now, rate, packet)-size)
	p.at = now
}

// next is when a full packet may leave; 0, at once.
func (p *pacer) next(rate, packet float64) time.Duration {
	if p.at == 0 {
		return 0
	}
	return p.at + max(apart, time.Duration((packet-p.left)/rate*float64(time.Second))+1)
}
