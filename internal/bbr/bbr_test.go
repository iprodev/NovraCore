// SPDX-License-Identifier: AGPL-3.0-or-later

package bbr

import (
	"testing"
	"time"
)

const (
	ms   = time.Millisecond
	mbit = 125000.0 // bytes a second
)

// holding is a line of so many bytes a second and so long both ways, at whose narrowest
// place as many bytes wait as it holds, times so much.
func holding(rate float64, soon time.Duration, times float64) *line {
	return &line{rate: rate, soon: soon, queue: rate * soon.Seconds() * times}
}

// A line is filled, whatever it loses of itself, up to a share that a path does not lose for
// nothing; and what is sent waits little on it. (Two runs are not the same, as the control
// tries for more at times of its own choice: what is asked is well beyond the worst of 150.)
func TestTheLineIsFilled(t *testing.T) {
	for _, tc := range []struct {
		name  string
		l     *line
		loss  float64
		least float64       // of the line, once it is found how quick it is
		mid   time.Duration // the most, in the middle, that a piece takes to come
	}{
		{"nothing lost", holding(20*mbit, 100*ms, 2), 0, .98, 70 * ms},
		{"1 % lost", holding(20*mbit, 100*ms, 2), .01, .96, 170 * ms},
		{"3 % lost", holding(20*mbit, 100*ms, 2), .03, .92, 190 * ms},
		{"10 % lost", holding(20*mbit, 100*ms, 2), .10, .79, 300 * ms},
		{"far away, 3 % lost", holding(20*mbit, 250*ms, 2), .03, .91, 600 * ms},
		{"slow, with a second of queue", holding(.72*mbit, 100*ms, 10), 0, .98, 120 * ms},
		{"quick and near", holding(100*mbit, 40*ms, 2), 0, .98, 30 * ms},
		{"no queue to speak of", holding(20*mbit, 100*ms, .05), 0, .96, 70 * ms},
		{"slow, and no queue", holding(2*mbit, 100*ms, .05), 0, .95, 120 * ms},
	} {
		tc.l.loss = tc.loss
		tc.l.run(20 * time.Second)
		if got, mid := tc.l.speed(4, 20), tc.l.delay(.5); got < tc.least || mid > tc.mid {
			t.Errorf("%s: %.1f %% of the line, and %v in the middle for a piece to come", tc.name, 100*got, mid)
		}
		more := .05
		if tc.l.queue < 2*full {
			more = .09 // two packets that come together are one too many
		}
		if lost := float64(tc.l.dropped) / float64(tc.l.sent); lost > tc.loss+more {
			t.Errorf("%s: %.1f %% did not come", tc.name, 100*lost)
		}
	}
}

// A line whose acknowledgements come in bunches is filled as well.
func TestAcknowledgementsInBunches(t *testing.T) {
	l := holding(20*mbit, 20*ms, 5)
	l.bunch = 20 * ms
	if got := l.run(15*time.Second).speed(3, 15); got < .95 {
		t.Errorf("%.1f %% of the line", 100*got)
	}
}

// Where there is nothing to send for a while, or the far end takes no more, as less than the
// line holds may be ahead of what is lost, what is known of the line stands.
func TestNothingToSend(t *testing.T) {
	// A download for five seconds, what wants says for a minute, and a download again.
	then := func(wants func(l *line, now time.Duration) bool) *line {
		l := holding(20*mbit, 100*ms, 4)
		l.wants = func(now time.Duration) bool {
			return now < 5*time.Second || now > 65*time.Second || wants(l, now)
		}
		return l.run(70 * time.Second)
	}
	messages := 0
	next, had, at := time.Duration(0), 0.0, 5*time.Second
	for name, l := range map[string]*line{
		"a message now and then": then(func(l *line, now time.Duration) bool {
			if n := int(now / (500 * ms)); n > messages {
				messages = n
				return true
			}
			return false
		}),
		"a video, in pieces of two seconds": then(func(l *line, now time.Duration) bool {
			if now < next {
				return false
			}
			if l.stream%1000 == 0 {
				next = now + 2*time.Second
				l.stream++
			}
			return true
		}),
		"an upload held to four fifths of the line": then(func(l *line, now time.Duration) bool {
			had = min(had+.8*20*mbit*(now-at).Seconds(), 100000)
			if at = now; had < full {
				return false
			}
			had -= full
			return true
		}),
		"nothing": then(func(*line, time.Duration) bool { return false }),
	} {
		if got := l.speed(66, 70); got < .95 {
			t.Errorf("%s: %.1f %% of the line in the seconds after it", name, 100*got)
		}
	}

	for _, tc := range []struct {
		name  string
		l     *line
		loss  float64
		least float64
	}{
		{"with a queue", holding(20*mbit, 100*ms, 4), 0, .97},
		{"with a queue, 1 % lost", holding(20*mbit, 100*ms, 4), .01, .95},
		{"with a queue, 3 % lost", holding(20*mbit, 100*ms, 4), .03, .91},
		{"with none", holding(20*mbit, 100*ms, .05), 0, .95},
	} {
		tc.l.loss, tc.l.credit = tc.loss, 768<<10
		if got := tc.l.run(20*time.Second).speed(4, 20); got < tc.least {
			t.Errorf("768 KB ahead at the most, %s: %.1f %% of the line", tc.name, 100*got)
		}
	}
}

// A line that becomes slow is not filled for long as if it were quick still, though there be
// less to send than it had carried; and one that becomes quick is found to be.
func TestALineThatChanges(t *testing.T) {
	change := func(l *line) *line {
		l.at = map[time.Duration]func(*line){
			10 * time.Second: func(l *line) { l.rate = 2 * mbit },
			25 * time.Second: func(l *line) { l.rate = 20 * mbit },
		}
		return l
	}
	l := change(holding(20*mbit, 100*ms, 4)).run(40 * time.Second)
	if slow, quick := l.speed(16, 25)*10, l.speed(30, 40); slow < .93 || quick < .95 {
		t.Errorf("%.1f %% of the line while slow, %.1f %% once quick again", 100*slow, 100*quick)
	}
	if w := l.waited(16*time.Second, 25*time.Second); w > 250*ms {
		t.Errorf("%v of queue on the slow line, in the middle", w)
	}
	// Five Mbit a second are to go: all the line did before, and more than it does now.
	l = change(holding(20*mbit, 100*ms, 4))
	had, at := 0.0, time.Duration(0)
	l.wants = func(now time.Duration) bool {
		had = min(had+5*mbit*(now-at).Seconds(), 1<<20)
		if at = now; had < full {
			return false
		}
		had -= full
		return true
	}
	l.run(25 * time.Second)
	if w := l.waited(18*time.Second, 25*time.Second); w > 400*ms {
		t.Errorf("%v of queue on the slow line, in the middle, with less to send than before", w)
	}
}

// What stood still for four seconds is filled again as soon as it goes on.
func TestALineThatStandsStill(t *testing.T) {
	l := holding(20*mbit, 100*ms, 4)
	l.stands = [2]time.Duration{15 * time.Second, 4 * time.Second}
	l.run(30 * time.Second)
	if got := l.speed(20, 30); got < .95 {
		t.Errorf("%.1f %% of the line in the ten seconds from one after it went on", 100*got)
	}
}

// quic-go stops counting packets as under way without an acknowledgement or a loss: keys that
// are dropped, a retry, a probe. It says each time how many are, and nothing drifts.
func TestWhatIsUnderWayIsAsQuicGoSays(t *testing.T) {
	l := holding(20*mbit, 100*ms, 2)
	last := time.Duration(0)
	l.leak = func(now time.Duration, inFlight int) int {
		if now-last < time.Second || inFlight < 20*full {
			return inFlight
		}
		last = now
		for _, pn := range l.order[:10] { // ten packets are forgotten
			if f := l.out[pn]; f != nil {
				inFlight -= f.size
				delete(l.out, pn)
				l.got[f.stream] = true
			}
		}
		return inFlight
	}
	l.run(60 * time.Second)
	if got := l.speed(40, 60); got < .96 {
		t.Errorf("%.1f %% of the line after 600 packets were forgotten", 100*got)
	}
	if looks := l.modes[looking].Seconds() / 60; looks > .05 {
		t.Errorf("%.1f %% of the time spent looking for the shortest round trip", 100*looks)
	}
}

// The round trip becomes longer for good, as on another path: it is looked for again, and the
// line is filled as before.
func TestARoundTripThatBecomesLonger(t *testing.T) {
	l := holding(20*mbit, 50*ms, 4)
	l.at = map[time.Duration]func(*line){10 * time.Second: func(l *line) { l.soon = 150 * ms }}
	l.run(50 * time.Second)
	if got := l.speed(35, 50); got < .93 || l.c.soonest < 140*ms {
		t.Errorf("%.1f %% of the line, and the shortest round trip is taken to be %v", 100*got, l.c.soonest)
	}
}

// How much leaves at once, and when the next does.
func TestThePace(t *testing.T) {
	const packet = 1000.0
	for _, line := range []struct {
		rate          float64
		first         int // packets at once after a while
		apart         time.Duration
		least, most   int // packets at each time after them
		perSecond     int
		withinPercent int
	}{
		{100e3, 4, 10 * ms, 1, 1, 100, 1},  // slow: one by one, as each is due
		{400e3, 4, 4 * ms, 1, 2, 400, 1},   // 1.6 packets each 4 ms
		{1e6, 8, 4 * ms, 4, 4, 1000, 1},    // no more than 4 ms apart
		{2e6, 14, 3 * ms, 6, 6, 2000, 1},   // six together
		{30e6, 150, ms, 30, 30, 30_000, 1}, // and no less than 1 ms
	} {
		var p pacer
		now := time.Hour
		burst := func() (n int) {
			for ; p.may(now, line.rate, packet); n++ {
				p.sent(now, line.rate, packet, packet)
			}
			return n
		}
		if n := burst(); n != line.first {
			t.Errorf("%.0f bytes a second: %d packets at once at the beginning, not %d", line.rate, n, line.first)
		}
		sent, times := 0, 0
		for end := now + time.Second; now < end; times++ {
			at := p.next(line.rate, packet)
			if off := at - now - line.apart; off < -ms/2 || off > ms/2 {
				t.Fatalf("%.0f bytes a second: the next after %v, not %v", line.rate, at-now, line.apart)
			}
			if p.may(at-10*time.Microsecond, line.rate, packet) {
				t.Fatalf("%.0f bytes a second: one may leave before", line.rate)
			}
			now = at
			n := burst()
			if n < line.least || n > line.most {
				t.Fatalf("%.0f bytes a second: %d packets at a time, not %d to %d", line.rate, n, line.least, line.most)
			}
			sent += n
		}
		if off := 100 * (sent - line.perSecond); off < -line.withinPercent*line.perSecond || off > line.withinPercent*line.perSecond {
			t.Errorf("%.0f bytes a second: %d packets in a second, at %d times", line.rate, sent, times)
		}
		now += time.Minute
		if n := burst(); n != line.first {
			t.Errorf("%.0f bytes a second: %d packets at once after a minute in which none left", line.rate, n)
		}
		// A timer that is late takes nothing from the pace.
		sent = 0
		for end := now + time.Second; now < end; {
			now = p.next(line.rate, packet) + 3*ms
			sent += burst()
		}
		if off := 100 * (sent - line.perSecond); off < -2*line.perSecond || off > 2*line.perSecond {
			t.Errorf("%.0f bytes a second: %d packets in a second where each timer is 3 ms late", line.rate, sent)
		}
	}
	if n := (&pacer{}).most(1000, packet); n != 4*packet {
		t.Errorf("%.0f bytes at once at a slow pace", n)
	}
}
