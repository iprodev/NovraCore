// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HistoryPoint is the machine at a moment, or over a minute or ten: then
// its averages, with the peaks in the Max fields.
type HistoryPoint struct {
	Time time.Time `json:"t"`
	// CPU is how busy the processors were, in percent; Steal, how much of
	// them the machine's host gave to others (SystemView), which points kept
	// before 2026-12-25 have in CPU.
	CPU   float64 `json:"cpu"`
	Steal float64 `json:"steal"`
	// Load is the load average of the last minute.
	Load float64 `json:"load"`
	// Memory and Swap are bytes used.
	Memory int64 `json:"mem"`
	Swap   int64 `json:"swap"`
	// Up and Down are bytes per second the network interfaces sent and
	// received; PacketsUp and PacketsDown, packets per second.
	Up          int64 `json:"up"`
	Down        int64 `json:"down"`
	PacketsUp   int64 `json:"pkt_up"`
	PacketsDown int64 `json:"pkt_down"`
	// DiskRead and DiskWrite are bytes per second read from and written
	// to the machine's disks.
	DiskRead  int64 `json:"disk_read"`
	DiskWrite int64 `json:"disk_write"`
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
	// less, 60 for two days or less, 600 for longer ones.
	Step   int            `json:"step"`
	Points []HistoryPoint `json:"points"`
}

const (
	historyEvery  = 2 * time.Second
	historyFine   = 1800 // an hour of points every two seconds
	historyMinute = 2880 // two days of minutes
	historyTen    = 1008 // a week of ten minutes
	// HistoryLongest is the longest window history keeps, in seconds.
	HistoryLongest = 7 * 86400
	// HistoryFile is where the minutes and the tens of minutes are kept,
	// beside the state file, so that a restart keeps them.
	HistoryFile = "history.json.gz"
	// historySaveEvery is how often they are written.
	historySaveEvery = 5 * time.Minute
)

// history keeps the machine's points: every two seconds for an hour,
// every minute for two days, and every ten minutes for a week.
type history struct {
	mu      sync.Mutex
	fine    []HistoryPoint
	minutes []HistoryPoint
	tens    []HistoryPoint
	minute  []HistoryPoint // this minute's points, until it is over
	ten     []HistoryPoint // these ten minutes' minutes, until they are over
	sampler sampler
	changed bool
}

// run takes a point every two seconds until ctx ends, and keeps the
// longer points in path (if not ""), now and then and at the end.
func (h *history) run(ctx context.Context, online func() int, path string) {
	t := time.NewTicker(historyEvery)
	defer t.Stop()
	save := time.NewTicker(historySaveEvery)
	defer save.Stop()
	for {
		select {
		case <-ctx.Done():
			if path != "" {
				h.save(path)
			}
			return
		case now := <-t.C:
			h.add(h.point(now, online()))
		case <-save.C:
			if path != "" {
				h.save(path)
			}
		}
	}
}

// point reads the machine now.
func (h *history) point(now time.Time, online int) HistoryPoint {
	r := h.sampler.rates()
	p := HistoryPoint{Time: now.UTC().Truncate(time.Second), CPU: tenths(r.cpu), Steal: tenths(r.steal),
		Up: r.send, Down: r.recv, PacketsUp: r.pktOut, PacketsDown: r.pktIn,
		DiskRead: r.diskRead, DiskWrite: r.diskWrite, Online: online}
	p.Load = loadNow()[0]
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
		h.changed = true
		if len(h.ten) > 0 && !m.Time.Truncate(10*time.Minute).Equal(h.ten[0].Time.Truncate(10*time.Minute)) {
			t := summary(h.ten)
			t.Time = t.Time.Truncate(10 * time.Minute)
			h.tens = appendCapped(h.tens, t, historyTen)
			h.ten = h.ten[:0]
		}
		h.ten = append(h.ten, m)
	}
	h.minute = append(h.minute, p)
	h.fine = appendCapped(h.fine, p, historyFine)
}

// summary is points as one: their averages, and their peaks.
func summary(ps []HistoryPoint) HistoryPoint {
	s := HistoryPoint{Time: ps[0].Time}
	var cpu, steal, load float64
	var mem, swap, up, down, pu, pd, dr, dw int64
	var tcp, udp, online int
	for _, p := range ps {
		cpu += p.CPU
		steal += p.Steal
		load += p.Load
		mem, swap, up, down = mem+p.Memory, swap+p.Swap, up+p.Up, down+p.Down
		pu, pd, dr, dw = pu+p.PacketsUp, pd+p.PacketsDown, dr+p.DiskRead, dw+p.DiskWrite
		tcp, udp, online = tcp+p.TCP, udp+p.UDP, online+p.Online
		s.CPUMax = max(s.CPUMax, p.CPU, p.CPUMax)
		s.UpMax = max(s.UpMax, p.Up, p.UpMax)
		s.DownMax = max(s.DownMax, p.Down, p.DownMax)
	}
	n := len(ps)
	s.CPU, s.Steal = tenths(cpu/float64(n)), tenths(steal/float64(n))
	s.Load = float64(int(load/float64(n)*100)) / 100
	s.Memory, s.Swap, s.Up, s.Down = mem/int64(n), swap/int64(n), up/int64(n), down/int64(n)
	s.PacketsUp, s.PacketsDown, s.DiskRead, s.DiskWrite = pu/int64(n), pd/int64(n), dr/int64(n), dw/int64(n)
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
// hour or less, every minute for two days or less, else every ten
// minutes; and at most most of them (each then the averages, and the
// peaks, of the points it stands for).
func (h *history) window(seconds int, now time.Time, most int) History {
	h.mu.Lock()
	defer h.mu.Unlock()
	seconds = min(max(seconds, 60), HistoryLongest)
	from := now.Add(-time.Duration(seconds) * time.Second)
	out := History{Step: int(historyEvery / time.Second)}
	src := h.fine
	switch {
	case seconds > historyMinute*60:
		out.Step = 600
		src = h.tens
		if len(h.ten) > 0 {
			t := summary(h.ten)
			t.Time = t.Time.Truncate(10 * time.Minute)
			src = append(append([]HistoryPoint(nil), h.tens...), t)
		}
	case seconds > historyFine*int(historyEvery/time.Second):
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

// kept is what the history file holds.
type kept struct {
	Minutes []HistoryPoint `json:"minutes"`
	Tens    []HistoryPoint `json:"tens"`
	Ten     []HistoryPoint `json:"ten,omitempty"`
}

// save writes the minutes and the tens of minutes to path, if they
// changed since they were last written.
func (h *history) save(path string) error {
	h.mu.Lock()
	if !h.changed {
		h.mu.Unlock()
		return nil
	}
	k := kept{Minutes: slices.Clone(h.minutes), Tens: slices.Clone(h.tens), Ten: slices.Clone(h.ten)}
	h.changed = false
	h.mu.Unlock()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if err := json.NewEncoder(z).Encode(k); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	return writeAtomic(path, buf.Bytes(), 0o600)
}

// load reads what save wrote, keeping what is still within its tier's
// time; a file not there is a history that begins now.
func (h *history) load(path string, now time.Time) error {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	z, err := gzip.NewReader(io.LimitReader(f, 16<<20))
	if err != nil {
		return err
	}
	var k kept
	if err := json.NewDecoder(io.LimitReader(z, 64<<20)).Decode(&k); err != nil {
		return err
	}
	within := func(ps []HistoryPoint, d time.Duration, most int) []HistoryPoint {
		var out []HistoryPoint
		for _, p := range ps {
			if now.Sub(p.Time) < d && !p.Time.After(now) {
				out = append(out, p)
			}
		}
		if len(out) > most {
			out = out[len(out)-most:]
		}
		return out
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.minutes = within(k.Minutes, historyMinute*time.Minute, historyMinute)
	h.tens = within(k.Tens, historyTen*10*time.Minute, historyTen)
	h.ten = within(k.Ten, 10*time.Minute, 10)
	return nil
}

// loadNow is the load averages of the last 1, 5 and 15 minutes.
func loadNow() [3]float64 {
	var l [3]float64
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		for i := 0; i < 3 && i < len(f); i++ {
			l[i], _ = strconv.ParseFloat(f[i], 64)
		}
	}
	return l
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
