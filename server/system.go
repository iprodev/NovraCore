// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SystemView is the machine the server runs on, as the API shows it: what
// a panel shows of each server, now. On systems other than Linux only
// what Go itself knows is filled in.
type SystemView struct {
	Time time.Time `json:"time"`
	// CPU is how busy the processors were over the last moments, in
	// percent of all of them; Cores, how many there are.
	CPU   float64 `json:"cpu"`
	Cores int     `json:"cores"`
	// Load is the load average over 1, 5 and 15 minutes.
	Load   [3]float64 `json:"load"`
	Memory Amounts    `json:"memory"`
	Swap   Amounts    `json:"swap"`
	// Disk is the file system the configuration is on.
	Disk Amounts `json:"disk"`
	// Uptime is how long the machine has run, in seconds.
	Uptime int64 `json:"uptime"`
	// Net is what the machine's network interfaces (not the loopback)
	// have carried: in all, and per second over the last moments.
	Net Traffic `json:"net"`
	// TCP and UDP are how many sockets of each the machine has.
	TCP int `json:"tcp"`
	UDP int `json:"udp"`
	// Process is novra-server itself.
	Process ProcessView `json:"process"`
	// Addresses are the machine's own (not loopback or link-local).
	Addresses []string `json:"addresses,omitempty"`
	// Online is how many devices are connected now, and how many by
	// each kind of way (a device on two ways counts in both).
	Online      int            `json:"online"`
	OnlineByWay map[string]int `json:"online_by_way"`
}

// Amounts are a total and how much of it is used, in bytes.
type Amounts struct {
	Total int64 `json:"total"`
	Used  int64 `json:"used"`
}

// Traffic is what went through, in bytes, and bytes per second now.
type Traffic struct {
	Sent     int64 `json:"sent"`
	Received int64 `json:"received"`
	SendRate int64 `json:"send_rate"`
	RecvRate int64 `json:"recv_rate"`
}

// ProcessView is the server's own process.
type ProcessView struct {
	Memory     int64 `json:"memory"`
	Goroutines int   `json:"goroutines"`
	Threads    int   `json:"threads"`
	// Uptime is how long the server has run, in seconds.
	Uptime  int64  `json:"uptime"`
	Version string `json:"version,omitempty"`
	// CanRestart: the API can start the program again.
	CanRestart bool `json:"can_restart"`
	// Log is the level the log is kept at, where the API shows it.
	Log string `json:"log,omitempty"`
}

// sampler keeps the last two readings of what moves (the processors'
// times, the network's counts), to say how fast it moved.
type sampler struct {
	mu   sync.Mutex
	last reading
}

type reading struct {
	at         time.Time
	busy, all  uint64
	sent, recv int64
}

// read reads the counters now.
func read() reading {
	r := reading{at: time.Now()}
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		line, _, _ := bytes.Cut(b, []byte("\n"))
		f := strings.Fields(string(line))
		if len(f) > 4 && f[0] == "cpu" {
			for i, v := range f[1:] {
				n, _ := strconv.ParseUint(v, 10, 64)
				r.all += n
				if i != 3 && i != 4 { // idle and iowait
					r.busy += n
				}
			}
		}
	}
	if b, err := os.ReadFile("/proc/net/dev"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			name, rest, ok := strings.Cut(sc.Text(), ":")
			if !ok || strings.TrimSpace(name) == "lo" {
				continue
			}
			f := strings.Fields(rest)
			if len(f) < 9 {
				continue
			}
			rx, _ := strconv.ParseInt(f[0], 10, 64)
			tx, _ := strconv.ParseInt(f[8], 10, 64)
			r.recv += rx
			r.sent += tx
		}
	}
	return r
}

// rates are how fast the processors and the network went since the last
// reading, which becomes this one. A first reading waits a moment for a
// second.
func (s *sampler) rates() (cpu float64, now reading, sendRate, recvRate int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.last
	if prev.at.IsZero() || time.Since(prev.at) > time.Minute {
		prev = read()
		time.Sleep(250 * time.Millisecond)
	}
	now = read()
	s.last = now
	if d := now.all - prev.all; d > 0 && now.all >= prev.all {
		cpu = float64(now.busy-prev.busy) / float64(d) * 100
	}
	if secs := now.at.Sub(prev.at).Seconds(); secs > 0 {
		sendRate = int64(float64(now.sent-prev.sent) / secs)
		recvRate = int64(float64(now.recv-prev.recv) / secs)
	}
	return cpu, now, max(sendRate, 0), max(recvRate, 0)
}

// System returns the machine's figures now.
func (s *Server) System() SystemView {
	v := SystemView{Time: s.now(), Cores: runtime.NumCPU()}
	cpu, r, sendRate, recvRate := s.sampler.rates()
	v.CPU = float64(int(cpu*10)) / 10
	v.Net = Traffic{Sent: r.sent, Received: r.recv, SendRate: sendRate, RecvRate: recvRate}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		for i := 0; i < 3 && i < len(f); i++ {
			v.Load[i], _ = strconv.ParseFloat(f[i], 64)
		}
	}
	v.Memory, v.Swap = memoryNow()
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 0 {
			up, _ := strconv.ParseFloat(f[0], 64)
			v.Uptime = int64(up)
		}
	}
	v.Disk = diskOf(s.dir)
	v.TCP = countLines("/proc/net/tcp") + countLines("/proc/net/tcp6")
	v.UDP = countLines("/proc/net/udp") + countLines("/proc/net/udp6")
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	v.Process = ProcessView{Memory: int64(ms.Sys), Goroutines: runtime.NumGoroutine()}
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			if rest, ok := strings.CutPrefix(line, "VmRSS:"); ok {
				if f := strings.Fields(rest); len(f) > 0 {
					n, _ := strconv.ParseInt(f[0], 10, 64)
					v.Process.Memory = n * 1024
				}
			}
		}
	}
	if !s.since.IsZero() {
		v.Process.Uptime = int64(s.now().Sub(s.since).Seconds())
	}
	v.Process.Threads = threadsNow()
	v.Process.Version = s.version
	v.Process.CanRestart = s.restart != nil
	if s.logs != nil {
		v.Process.Log = levelName(s.logs.Level())
	}
	v.Addresses = machineAddresses()
	v.Online, v.OnlineByWay = s.onlineByWay()
	return v
}

// onlineByWay counts the devices connected, in all and by kind of way.
func (s *Server) onlineByWay() (int, map[string]int) {
	by := map[string]int{}
	n := 0
	for _, devices := range s.book.online() {
		for _, d := range devices {
			n++
			for _, w := range d.Ways {
				by[w]++
			}
		}
	}
	return n, by
}

// onlineDevices is how many devices are connected now.
func (s *Server) onlineDevices() int {
	n, _ := s.onlineByWay()
	return n
}

// countLines is how many entries a /proc/net table has: its lines but the
// heading.
func countLines(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n := bytes.Count(b, []byte("\n"))
	if n > 0 {
		n-- // the heading
	}
	return n
}
