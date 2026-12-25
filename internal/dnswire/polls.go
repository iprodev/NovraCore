// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"hash/maphash"
	"sync"
	"time"
)

// polls says how many queries more are sent for an answer that the server filled, on a link
// that sends them as they come (transport.Renamer.Itself): of those a resolver's budget
// holds back, one more for each is right, as there are always too few. Without a budget that
// doubles them each round trip, and once there are as many as the server has packets for,
// half of what is sent after that comes back empty.
//
// So, a round being what was sent before its first answer came: after a round in which an
// answer came back empty, one query more is sent for each eighth filled one; after one with
// none empty twice as many as in the round before, up to one for each. After a pause it
// begins with one for each.
type polls struct {
	mu   sync.Mutex
	seed maphash.Seed
	// sent is, by its name, the number of each query out, of the last pollsKnown.
	sent map[uint64]uint64
	ring [pollsKnown]uint64
	last uint64 // the number of the last one sent

	round  uint64 // the last one sent as the round began
	empty  bool   // an answer in it was
	eighth int    // for how many of eight filled answers one more is sent
	filled int
	at     time.Time // the last answer with something in it
}

const (
	pollsKnown = 1024
	// pollsPause is after how long without data it begins anew.
	pollsPause = time.Second
)

func newPolls() *polls {
	return &polls{seed: maphash.MakeSeed(), sent: make(map[uint64]uint64, pollsKnown), eighth: 8}
}

// asked notes a query sent, by its name before the zone.
func (p *polls) asked(question string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := maphash.String(p.seed, question)
	p.last++
	at := &p.ring[p.last%pollsKnown]
	if p.sent[*at] == p.last-pollsKnown {
		delete(p.sent, *at)
	}
	*at = key
	p.sent[key] = p.last
}

// answered notes an answer to question, and says whether one query more is sent for it than
// it takes the place of: filled is that it was, empty that it had nothing in it.
func (p *polls) answered(question string, filled, empty bool, now time.Time) (more bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.sent[maphash.String(p.seed, question)]
	if !empty {
		if now.Sub(p.at) >= pollsPause {
			p.eighth, p.empty, p.round, p.filled = 8, false, p.last, 0
		}
		p.at = now
	}
	if n > p.round {
		// The first of those sent since the round began: another begins.
		if p.empty {
			p.eighth = 1
		} else {
			p.eighth = min(8, 2*p.eighth)
		}
		p.round, p.empty = p.last, false
	}
	if empty {
		p.empty = true
		return false
	}
	if !filled || p.empty {
		return false
	}
	p.filled += p.eighth
	if p.filled >= 8 {
		p.filled -= 8
		return true
	}
	return false
}
