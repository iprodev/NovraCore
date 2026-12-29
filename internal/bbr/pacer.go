// SPDX-License-Identifier: AGPL-3.0-or-later

package bbr

import "time"

const (
	// together is how many packets leave at a time, where so many go at the pace in
	// apartMost at the most; in apartLeast it may be more. Whatever is acknowledged
	// meanwhile, none leaves between two times: each costs the processor more than the
	// packets do, which a system may take together. On a slow line they leave one by one.
	together   = 6
	apartLeast = time.Millisecond
	apartMost  = 4 * time.Millisecond
	// tooLate is how late a timer may come and all that might have left meanwhile still
	// leaves: with what goes at one time, it is what may leave in one go after a while in
	// which nothing did; and that is so many packets at the least.
	tooLate       = 4 * time.Millisecond
	atOncePackets = 4
)

// apart is how long there is between two times that packets leave.
func apart(rate, packet float64) time.Duration {
	return time.Duration(min(max(together*packet/rate*float64(time.Second), float64(apartLeast)), float64(apartMost)))
}

// pacer spreads packets out in time.
type pacer struct {
	left float64 // bytes that might have left at the time at, and did not
	at   time.Duration
}

func (p *pacer) most(rate, packet float64) float64 {
	return max(rate*(apart(rate, packet)+tooLate).Seconds(), atOncePackets*packet)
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
	return (now == p.at || now-p.at >= apart(rate, packet)) && p.budget(now, rate, packet) >= packet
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
	return p.at + max(apart(rate, packet), time.Duration((packet-p.left)/rate*float64(time.Second))+1)
}
