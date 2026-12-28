// SPDX-License-Identifier: AGPL-3.0-or-later

package bbr

import (
	"fmt"
	"testing"
	"time"
)

const ms = time.Millisecond

func TestTry(t *testing.T) {
	M := 125000.0
	bdp := func(rate float64, rtt time.Duration, x float64) float64 { return rate * rtt.Seconds() * x }
	for _, x := range []struct {
		name string
		l    *line
		long time.Duration
	}{
		{"20M 100ms", &line{rate: 20 * M, soon: 100 * ms, queue: bdp(20*M, 100*ms, 2)}, 40 * time.Second},
		{"20M 100ms loss1", &line{rate: 20 * M, soon: 100 * ms, queue: bdp(20*M, 100*ms, 2), loss: .01}, 40 * time.Second},
		{"20M 100ms loss3", &line{rate: 20 * M, soon: 100 * ms, queue: bdp(20*M, 100*ms, 2), loss: .03}, 40 * time.Second},
		{"20M 100ms loss10", &line{rate: 20 * M, soon: 100 * ms, queue: bdp(20*M, 100*ms, 2), loss: .10}, 40 * time.Second},
		{"20M 100ms loss15", &line{rate: 20 * M, soon: 100 * ms, queue: bdp(20*M, 100*ms, 2), loss: .15}, 40 * time.Second},
		{"20M 100ms loss20", &line{rate: 20 * M, soon: 100 * ms, queue: bdp(20*M, 100*ms, 2), loss: .20}, 40 * time.Second},
		{"20M 250ms loss3", &line{rate: 20 * M, soon: 250 * ms, queue: bdp(20*M, 250*ms, 2), loss: .03}, 40 * time.Second},
		{"20M 100ms queue 5ms", &line{rate: 20 * M, soon: 100 * ms, queue: 20 * M * .005}, 40 * time.Second},
		{"2M 100ms queue 5ms", &line{rate: 2 * M, soon: 100 * ms, queue: 2 * M * .005}, 40 * time.Second},
		{"2M 100ms queue 50ms", &line{rate: 2 * M, soon: 100 * ms, queue: 2 * M * .05}, 40 * time.Second},
		{"0.7M 100ms queue 1s", &line{rate: .72 * M, soon: 100 * ms, queue: .72 * M}, 40 * time.Second},
		{"100M 40ms", &line{rate: 100 * M, soon: 40 * ms, queue: bdp(100*M, 40*ms, 2)}, 20 * time.Second},
		{"20M 20ms bunch 20ms", &line{rate: 20 * M, soon: 20 * ms, queue: bdp(20*M, 20*ms, 5), bunch: 20 * ms}, 20 * time.Second},
		{"stands", &line{rate: 20 * M, soon: 100 * ms, queue: bdp(20*M, 100*ms, 4), stands: [2]time.Duration{15 * time.Second, 4 * time.Second}}, 60 * time.Second},
		{"20 to 2 and back", &line{rate: 20 * M, soon: 100 * ms, queue: bdp(20*M, 100*ms, 4), at: map[time.Duration]func(*line){
			10 * time.Second: func(l *line) { l.rate = 2 * M }, 25 * time.Second: func(l *line) { l.rate = 20 * M }}}, 40 * time.Second},
		{"pieces of 32K", &line{rate: 20 * M, soon: 100 * ms, queue: bdp(20*M, 100*ms, 2), pieces: 32 << 10, gap: 200 * time.Microsecond}, 40 * time.Second},
	} {
		at := time.Now()
		x.l.run(x.long)
		s := ""
		for m := range looking + 1 {
			s += fmt.Sprintf(" %s %.0f%%", m, 100*x.l.modes[m].Seconds()/x.long.Seconds())
		}
		secs := ""
		for i := range min(len(x.l.seconds), 40) {
			secs += fmt.Sprintf(" %.0f", 100*float64(x.l.seconds[i])/x.l.rate)
		}
		fmt.Printf("%-22s %5.1f%% of the line, delay mid %v 95%% %v, lost %.1f%%,%s (%v)\n   %s\n", x.name, 100*float64(x.l.came)/x.long.Seconds()/x.l.rate, x.l.delay(.5), x.l.delay(.95), 100*float64(x.l.dropped)/float64(x.l.sent), s, time.Since(at).Round(ms), secs)
	}
}
