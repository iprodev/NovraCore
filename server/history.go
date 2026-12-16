// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HistoryPoint is the machine at a moment, or over a minute: then its
// averages, with the peaks in the Max fields.
type HistoryPoint struct {
	Time time.Time `json:"t"`
	// CPU is how busy the processors were, in percent.
	CPU float64 `json:"cpu"`
	// Memory and Swap are bytes used.
	Memory int64 `json:"mem"`
	Swap   int64 `json:"swap"`
	// Up and Down are bytes per second the network interfaces sent and
	// received.
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
	// TCP and UDP are how many sockets of each the machine had.
	TCP int `json:"tcp"`
	UDP int `json:"udp"`
	// Online is how many devices were connected.
	Online int `json:"online"`

	CPUMax  float64 `json:"cpu_max,omitempty"`
	UpMax   int64   `json:"up_max,omitempty"`
	DownMax int64   `json:"down_max,omitempty"`
}

// History is the machine over a window of time.
type History struct {
	// Step is the seconds between points: 2 for windows of an hour or
	// less, 60 for longer ones (points are then minutes).
	Step   int            `json:"step"`
	Points []HistoryPoint `json:"points"`
}

const (
	historyEvery  = 2 * time.Second
	historyFine   = 1800 // an hour of points every two seconds
	historyMinute = 1440 // a day of minutes
	// HistoryLongest is the longest window history keeps, in seconds.
	HistoryLongest = 86400
)

// history keeps the machine's points: every two seconds for an hour, and
// every minute for a day.
type history struct {
	mu      sync.Mutex
	fine    []HistoryPoint
	minutes []HistoryPoint
	minute  []HistoryPoint // this minute's points, until it is over
	sampler sampler
}

// run takes a point every two seconds until ctx ends.
func (h *history) run(ctx context.Context, online func() int) {
	t := time.NewTicker(historyEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			h.add(h.point(now, online()))
		}
	}
}

// point reads the machine now.
func (h *history) point(now time.Time, online int) HistoryPoint {
	cpu, _, up, down := h.sampler.rates()
	p := HistoryPoint{Time: now.UTC().Truncate(time.Second), CPU: float64(int(cpu*10)) / 10, Up: up, Down: down, Online: online}
	mem, swap := memoryNow()
	p.Memory, p.Swap = mem.Used, swap.Used
	p.TCP = countLines("/proc/net/tcp") + countLines("/proc/net/tcp6")
	p.UDP = countLines("/proc/net/udp") + countLines("/proc/net/udp6")
	return p
}

func (h *history) add(p HistoryPoint) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.minute) > 0 && !p.Time.Truncate(time.Minute).Equal(h.minute[0].Time.Truncate(time.Minute)) {
		m := summary(h.minute)
		m.Time = m.Time.Truncate(time.Minute)
		h.minutes = appendCapped(h.minutes, m, historyMinute)
		h.minute = h.minute[:0]
	}
	h.minute = append(h.minute, p)
	h.fine = appendCapped(h.fine, p, historyFine)
}

// summary is a minute's points as one: their averages, and their peaks.
func summary(ps []HistoryPoint) HistoryPoint {
	s := HistoryPoint{Time: ps[0].Time}
	var cpu float64
	var mem, swap, up, down int64
	var tcp, udp, online int
	for _, p := range ps {
		cpu += p.CPU
		mem, swap, up, down = mem+p.Memory, swap+p.Swap, up+p.Up, down+p.Down
		tcp, udp, online = tcp+p.TCP, udp+p.UDP, online+p.Online
		s.CPUMax = max(s.CPUMax, p.CPU, p.CPUMax)
		s.UpMax = max(s.UpMax, p.Up, p.UpMax)
		s.DownMax = max(s.DownMax, p.Down, p.DownMax)
	}
	n := len(ps)
	s.CPU = float64(int(cpu/float64(n)*10)) / 10
	s.Memory, s.Swap, s.Up, s.Down = mem/int64(n), swap/int64(n), up/int64(n), down/int64(n)
	s.TCP, s.UDP, s.Online = tcp/n, udp/n, online/n
	return s
}

func appendCapped(ps []HistoryPoint, p HistoryPoint, most int) []HistoryPoint {
	ps = append(ps, p)
	if len(ps) > most {
		ps = append(ps[:0], ps[len(ps)-most:]...)
	}
	return ps
}

// window returns the points of the last seconds: every two seconds for an
// hour or less, else every minute; and at most most of them (each then
// the averages, and the peaks, of the points it stands for).
func (h *history) window(seconds int, now time.Time, most int) History {
	h.mu.Lock()
	defer h.mu.Unlock()
	seconds = min(max(seconds, 60), HistoryLongest)
	from := now.Add(-time.Duration(seconds) * time.Second)
	out := History{Step: int(historyEvery / time.Second)}
	src := h.fine
	if seconds > historyFine*int(historyEvery/time.Second) {
		out.Step = 60
		src = h.minutes
		if len(h.minute) > 0 {
			m := summary(h.minute)
			m.Time = m.Time.Truncate(time.Minute)
			src = append(append([]HistoryPoint(nil), h.minutes...), m)
		}
	}
	var in []HistoryPoint
	for _, p := range src {
		if !p.Time.Before(from) {
			in = append(in, p)
		}
	}
	out.Points = []HistoryPoint{}
	if most <= 0 || len(in) <= most {
		out.Points = append(out.Points, in...)
		return out
	}
	each := (len(in) + most - 1) / most
	out.Step *= each
	for i := 0; i < len(in); i += each {
		out.Points = append(out.Points, summary(in[i:min(i+each, len(in))]))
	}
	return out
}

// memoryNow is the memory and swap in use, from /proc/meminfo.
func memoryNow() (memory, swap Amounts) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	m := map[string]int64{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		if f := strings.Fields(rest); len(f) > 0 {
			n, _ := strconv.ParseInt(f[0], 10, 64)
			m[k] = n * 1024
		}
	}
	return Amounts{Total: m["MemTotal"], Used: m["MemTotal"] - m["MemAvailable"]},
		Amounts{Total: m["SwapTotal"], Used: m["SwapTotal"] - m["SwapFree"]}
}

// machineAddresses are the machine's addresses the world may reach it at:
// global ones, IPv4 first.
func machineAddresses() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var v4, v6 []string
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || !n.IP.IsGlobalUnicast() {
			continue
		}
		if n.IP.To4() != nil {
			v4 = append(v4, n.IP.String())
		} else {
			v6 = append(v6, n.IP.String())
		}
	}
	return append(v4, v6...)
}

// threadsNow is how many threads the process has, from /proc/self/status.
func threadsNow() int {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "Threads:"); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(rest))
			return n
		}
	}
	return 0
}
