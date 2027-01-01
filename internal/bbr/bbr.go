// SPDX-License-Identifier: AGPL-3.0-or-later

// Package bbr is how much, and how fast, the ways over QUIC and WebRTC send. It measures
// what the network delivers in a second and how soon the far end answers at the
// soonest, and keeps under way about what the two together hold: a little more
// now and then, to see whether there is room, and a little less after it. That a
// packet was lost is no reason to slow down by itself. quic-go's own control
// (NewReno) takes every loss for a sign that the line is full, and on a line that
// loses one packet in a hundred of itself comes to a tenth of what it could do.
//
// The idea, its four modes and their gains are those of BBR (Cardwell, Cheng,
// Gunn, Yeganeh, Jacobson: "BBR: Congestion-Based Congestion Control", ACM Queue
// 14-5, 2016; draft-ietf-ccwg-bbr). Where this one goes another way it is said.
//
// How many bytes are under way it does not count itself: quic-go says so each
// time. Packets stop being under way without an acknowledgement or a loss, too,
// and a count of its own would only ever drift upwards.
package bbr

import (
	"math/rand/v2"
	"slices"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"
)

// Name is what a log calls it.
const Name = "bbr"

const (
	// The beginning sends this much faster than was delivered, so that what is
	// delivered can double each round (2/ln 2), and drains what that queued.
	startGain = 2.885
	drainGain = 1 / startGain
	// Every now and then a round sends faster, and the next slower.
	upGain   = 1.25
	downGain = 0.75
	// windowGain is how much may be under way, in what the line holds: a line
	// that acknowledges in bunches is kept filled.
	windowGain = 2
	// margin is what is left free of what was measured, so that a queue that
	// has built up goes away with time.
	margin = 0.99

	// firstWindow is what may be under way before anything is known, as much as
	// quic-go begins with; leastWindow, always. In packets, as is mostWindow.
	firstWindow = 32
	leastWindow = 4
	mostWindow  = 10000
	// spare is what is added to a window for acknowledgements that wait for a
	// second packet, in packets.
	spare = 3

	// lateRounds is of how many rounds the most delivered counts.
	lateRounds = 10
	// bunched is the most that is allowed for acknowledgements that come in
	// bunches, as the time it takes at the rate measured.
	bunched = 100 * time.Millisecond
	// cruiseRounds is for how many of the shortest round trips the line is let
	// be between two tries for more; one more or less, so that connections that
	// share a line do not try together.
	cruiseRounds = 6
	// flatRounds in a row without a quarter more delivered end the beginning.
	flatRounds = 3
	// crowded is the share of packets lost from which a loss does tell something:
	// what was sent on top did not get through.
	crowded = 0.15

	// The shortest round trip is looked for again when it was not seen for
	// soonFor: for quietFor, and a round, half of what the line holds is under
	// way.
	soonFor  = 10 * time.Second
	quietFor = 200 * time.Millisecond

	// hungry is the share of a round's bytes that could have gone and were not
	// there from which the round says nothing of the line.
	hungry = 0.05
)

type mode uint8

const (
	starting mode = iota
	draining
	cruising
	trying  // for more
	easing  // after it
	looking // for the shortest round trip
)

func (m mode) String() string {
	return [...]string{"starting", "draining", "cruising", "trying", "easing", "looking"}[m]
}

// Control is the congestion control of one connection on one path.
type Control struct {
	packet float64 // the size of a full one

	// What was delivered, counted from the beginning, and when it last grew;
	// firstSent is when the newest of the packets delivered had been sent.
	delivered   int64
	deliveredAt time.Duration
	firstSent   time.Duration

	// What is told at once: since the last Told.
	acked, lost int64
	newest      quic.PacketMark

	// A round ends when a packet sent after it began is acknowledged.
	roundEnds                 int64
	slotAt                    time.Duration // when what rates takes in now began
	roundAcked, roundLost     int64
	missed                    float64 // that could have gone, and was not there
	starved                   time.Duration
	wasHungry, stood, told    bool
	rates, bunches            lately
	bunchAt                   time.Duration
	bunch                     float64
	soonest                   time.Duration // the shortest round trip
	soonestAt                 time.Duration // when it was last seen
	mode                      mode
	since                     time.Duration // the mode
	rounds                    int           // that ended in it
	modeAcked, modeLost       int64
	cruise                    time.Duration
	full                      bool    // the line was filled once
	fullRate                  float64 // what was delivered when it last grew by a quarter
	flat                      int
	window                    float64
	lookedSoonest, lookedFrom time.Duration

	pacer pacer
}

// New returns the control of a new connection.
func New() quic.CongestionController { return newControl() }

// NewControl returns the same for what sends by itself: data channels (internal/rtc).
func NewControl() *Control { return newControl() }

func newControl() *Control {
	c := &Control{packet: 1252}
	c.window = firstWindow * c.packet
	return c
}

// lately is the most of something in each of the last rounds that said something
// of the line.
type lately struct {
	of [lateRounds]float64
	at int
}

func (l *lately) saw(x float64) { l.of[l.at] = max(l.of[l.at], x) }

func (l *lately) next() {
	l.at = (l.at + 1) % lateRounds
	l.of[l.at] = 0
}

func (l *lately) most() float64 { return slices.Max(l.of[:]) }

// holds is what the line has under way with nothing queued, times gain.
func (c *Control) holds(gain float64) float64 {
	return gain * c.rates.most() * c.soonest.Seconds()
}

func (c *Control) gain() float64 {
	switch c.mode {
	case starting:
		return startGain
	case draining:
		return drainGain
	case trying:
		return upGain
	case easing:
		return downGain
	}
	return 1
}

// rate is how fast to send now, in bytes a second.
func (c *Control) rate() float64 {
	soonest := c.soonest
	if soonest == 0 {
		soonest = 100 * time.Millisecond // as quic-go supposes before it knows
	}
	rate := c.gain() * margin * c.rates.most()
	// As long as no round said anything of the line, what was delivered may only
	// be what there was to send; and the least window goes in a round trip
	// whatever was seen.
	least := leastWindow * c.packet
	if !c.told {
		least = startGain * firstWindow * c.packet
	}
	return max(rate, least/max(soonest, time.Millisecond).Seconds())
}

// Rate is how many bytes are to leave in a second now.
func (c *Control) Rate() float64 { return c.rate() }

// Window is how many bytes may be under way.
func (c *Control) Window() int {
	w := c.window
	if c.mode == looking {
		w = min(w, max(c.holds(0.5), leastWindow*c.packet))
	}
	return int(w)
}

// SetPacketSize says how large a full packet is.
func (c *Control) SetPacketSize(size int) { c.packet = float64(size) }

// MaySend reports whether a packet may leave now, as far as the pace goes.
func (c *Control) MaySend(now time.Duration) bool {
	return c.pacer.may(now, c.rate(), c.packet)
}

// NextSend is when the next may.
func (c *Control) NextSend() time.Duration { return c.pacer.next(c.rate(), c.packet) }

// Sent is told of every packet that leaves and is to be acknowledged, with how
// many bytes were under way before it; what it returns is given back with what
// became of it.
func (c *Control) Sent(now time.Duration, size, inFlight int) quic.PacketMark {
	c.fed(now)
	c.starved = 0
	if inFlight == 0 {
		// Nothing was under way: what is measured begins here.
		c.firstSent, c.deliveredAt = now, now
		switch c.mode {
		case trying, easing:
			c.enter(cruising, now)
		case looking:
			c.looked(now) // nothing is queued on a line that was empty
		}
	}
	c.pacer.sent(now, c.rate(), c.packet, float64(size))
	return quic.PacketMark{SentAt: now, InFlight: inFlight + size, FirstSentAt: c.firstSent, Delivered: c.delivered, DeliveredAt: c.deliveredAt}
}

// NothingToSend is told whenever a packet might leave and there is none: the
// application has no more, or the far end takes no more.
func (c *Control) NothingToSend(now time.Duration) {
	if c.starved == 0 {
		c.starved = now
	}
}

// fed counts what could have gone since there was nothing to send. What the pace
// makes up for at once was not missed: whoever writes to a stream does so in
// pieces, with a moment between them.
func (c *Control) fed(now time.Duration) {
	if c.starved == 0 || now <= c.starved {
		return
	}
	rate := c.rate()
	room := c.pacer.most(rate, c.packet) - c.pacer.budget(c.starved, rate, c.packet)
	c.missed += max(0, rate*(now-c.starved).Seconds()-room)
	c.starved = now
}

// Acked is told of a packet that was acknowledged.
func (c *Control) Acked(m quic.PacketMark, size int) {
	if c.acked == 0 || m.SentAt >= c.newest.SentAt {
		c.newest = m
	}
	c.acked += int64(size)
}

// Lost is told of a packet that was not.
func (c *Control) Lost(_ quic.PacketMark, size int) { c.lost += int64(size) }

// Told ends what an acknowledgement, or a timer, had to tell. soon is the round
// trip it measured, 0 if none; inFlight, what is under way after it.
func (c *Control) Told(now, soon time.Duration, inFlight int) {
	acked, lost := c.acked, c.lost
	c.acked, c.lost = 0, 0
	c.roundLost += lost
	c.modeLost += lost
	if acked > 0 {
		c.deliver(now, acked)
	}
	if soon > 0 {
		c.answered(now, soon, inFlight)
	}
	c.go_on(now, float64(inFlight))
	c.setWindow(float64(acked))
}

// deliver takes in what was delivered.
func (c *Control) deliver(now time.Duration, acked int64) {
	// Where nothing came for so long that it is not for the line to be slow, the
	// round says nothing of how fast it is while it goes.
	if now-c.deliveredAt > max(4*c.soonest, 500*time.Millisecond) {
		c.stood = true
	}
	c.came(now, float64(acked))
	m := c.newest
	c.delivered += acked
	c.deliveredAt, c.firstSent = now, m.SentAt
	c.roundAcked += acked
	c.modeAcked += acked

	// Of the time it took to send so much and that in which it came the longer
	// one: the other may be of packets, or acknowledgements, that came in a bunch.
	took := max(m.SentAt-m.FirstSentAt, now-m.DeliveredAt)
	if took > 0 && took >= c.soonest {
		c.rates.saw(float64(c.delivered-m.Delivered) / took.Seconds())
	}
	if m.Delivered >= c.roundEnds {
		c.endRound(now, m)
	} else if c.soonest > 0 && now-c.slotAt > 2*c.soonest && c.missed == 0 && !c.wasHungry && !c.stood && c.full && c.mode != looking {
		// Rounds are long where much is queued. BBR's own ten may be a minute
		// then, in which a line that has become slow is believed to be fast.
		c.nextSlot(now)
	}
}

func (c *Control) nextSlot(now time.Duration) {
	c.rates.next()
	c.bunches.next()
	c.slotAt = now
}

// came sees how much more was acknowledged at once than the line delivers in the
// time since: so much more has to be under way for there to be something on it
// until the next bunch.
func (c *Control) came(now time.Duration, acked float64) {
	due := c.rates.most() * (now - c.bunchAt).Seconds()
	if c.bunch <= due || c.stood {
		c.bunchAt, c.bunch, due = now, 0, 0
	}
	c.bunch += acked
	c.bunches.saw(min(c.bunch-due, c.rates.most()*bunched.Seconds()))
}

// endRound ends the round that began before the packet of m left.
func (c *Control) endRound(now time.Duration, m quic.PacketMark) {
	c.fed(now)
	lost := share(c.roundLost, c.roundAcked)
	isHungry := c.missed > hungry*float64(c.roundAcked)
	// With as much under way as the line holds it had something to do until this
	// packet was through, whatever there was to send meanwhile.
	busy := float64(m.InFlight) >= c.holds(1)
	tells := (busy || !isHungry && !c.wasHungry) && !c.stood && c.mode != looking
	if tells {
		c.told = true
		if !c.full {
			if most := c.rates.most(); most >= 1.25*c.fullRate {
				c.fullRate, c.flat = most, 0
			} else if c.flat++; c.flat >= flatRounds || lost > crowded {
				c.full = true
			}
		}
		c.nextSlot(now)
	}
	c.wasHungry, c.stood = isHungry, false
	c.roundEnds, c.roundAcked, c.roundLost, c.missed = c.delivered, 0, 0, 0
	c.rounds++
}

func share(lost, acked int64) float64 {
	if lost+acked == 0 {
		return 0
	}
	return float64(lost) / float64(lost+acked)
}

// answered takes in how soon the far end answered.
func (c *Control) answered(now, soon time.Duration, inFlight int) {
	if c.mode == looking {
		if c.lookedSoonest == 0 || soon < c.lookedSoonest {
			c.lookedSoonest = soon
		}
	}
	switch {
	case c.soonest == 0 || soon < c.soonest:
		c.soonest, c.soonestAt = soon, now
	case soon <= c.soonest+c.soonest/64:
		c.soonestAt = now // as good as the shortest
	case now-c.soonestAt > soonFor && c.mode != looking:
		c.enter(looking, now)
		c.lookedSoonest, c.lookedFrom = 0, 0
	}
	if c.mode == looking && c.lookedFrom == 0 && inFlight <= c.Window() {
		c.lookedFrom, c.rounds = now, 0
	}
}

// looked ends the search for the shortest round trip.
func (c *Control) looked(now time.Duration) {
	if c.lookedSoonest > 0 {
		c.soonest = c.lookedSoonest
	}
	c.soonestAt = now
	if c.full {
		c.enter(cruising, now)
	} else {
		c.enter(starting, now)
	}
}

func (c *Control) enter(m mode, now time.Duration) {
	c.mode, c.since, c.rounds = m, now, 0
	c.modeAcked, c.modeLost = 0, 0
	if m == cruising {
		c.cruise = time.Duration((cruiseRounds - 1 + 2*rand.Float64()) * float64(c.soonest))
	}
}

// go_on goes from one mode to the next.
func (c *Control) go_on(now time.Duration, inFlight float64) {
	in := now - c.since
	switch c.mode {
	case starting:
		if c.full {
			c.enter(draining, now)
		}
	case draining:
		if inFlight <= c.holds(1) {
			c.enter(cruising, now)
		}
	case cruising:
		if in >= c.cruise {
			c.enter(trying, now)
		}
	case trying:
		// Until there is as much under way as was to be: where the line does
		// deliver more, that is more and more, and it goes on.
		if c.rounds >= 1 && in >= c.soonest && (inFlight >= c.holds(upGain) || share(c.modeLost, c.modeAcked) > crowded) {
			c.enter(easing, now)
		}
	case easing:
		if inFlight <= c.holds(1) || in >= c.soonest {
			c.enter(cruising, now)
		}
	case looking:
		if c.lookedFrom > 0 && c.rounds >= 1 && now-c.lookedFrom >= quietFor {
			c.looked(now)
		}
	}
}

func (c *Control) setWindow(acked float64) {
	gain := float64(windowGain)
	if c.mode == starting || c.mode == draining {
		gain = startGain
	}
	target := c.holds(gain) + c.bunches.most() + spare*c.packet
	switch {
	case c.full:
		c.window = min(c.window+acked, target)
	case c.window < target:
		c.window += acked
	}
	c.window = min(max(c.window, leastWindow*c.packet), mostWindow*c.packet)
}
