// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"net/netip"
	"os"
	"runtime"
	"slices"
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
	// Steal is how much of them the machine's host gave to others while
	// this machine had something to do, in percent: none of it is CPU.
	Steal float64 `json:"steal"`
	// Load is the load average over 1, 5 and 15 minutes.
	Load   [3]float64 `json:"load"`
	Memory Amounts    `json:"memory"`
	Swap   Amounts    `json:"swap"`
	// Disk is the file system the configuration is on.
	Disk Amounts `json:"disk"`
	// DiskIO is what the disks read and write now.
	DiskIO DiskIO `json:"disk_io"`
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
	// Country is where the machine's public address is (ISO code), and
	// Provider whose network it is in, as far as the lists know.
	Country  string `json:"country,omitempty"`
	Provider string `json:"provider,omitempty"`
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
	// Packets a second, out and in.
	SendPackets int64 `json:"send_pps"`
	RecvPackets int64 `json:"recv_pps"`
}

// DiskIO is what the disks read and write now, in bytes a second.
type DiskIO struct {
	ReadRate  int64 `json:"read_rate"`
	WriteRate int64 `json:"write_rate"`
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
// times, the network's and the disks' counts), to say how fast it moved.
type sampler struct {
	mu   sync.Mutex
	last reading
}

type reading struct {
	at             time.Time
	cpu            cpuTimes
	sent, recv     int64
	pktOut, pktIn  int64
	diskRd, diskWr int64
}

// rates are how fast things moved between two readings, per second.
type rates struct {
	cpu, steal          float64
	send, recv          int64
	pktOut, pktIn       int64
	diskRead, diskWrite int64
	now                 reading
}

// procStat is where Linux says how the processors' time went.
var procStat = "/proc/stat"

// cpuTimes is how the time of all processors together went, in ticks since the
// machine started: busy, stolen by the machine's host for others, and in all.
type cpuTimes struct{ busy, stolen, all uint64 }

// cpuTimesOf reads them from what /proc/stat says: user, nice, system, idle,
// iowait, irq, softirq, steal, guest and guest_nice, of which the last two are
// in the first two already. Older systems say fewer.
func cpuTimesOf(stat []byte) (t cpuTimes) {
	line, _, _ := bytes.Cut(stat, []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) < 5 || f[0] != "cpu" {
		return t
	}
	for i, v := range f[1:min(len(f), 9)] {
		n, _ := strconv.ParseUint(v, 10, 64)
		t.all += n
		switch i {
		case 3, 4: // idle, and idle for want of a disk
		case 7:
			t.stolen += n
		default:
			t.busy += n
		}
	}
	return t
}

// read reads the counters now.
func read() reading {
	r := reading{at: time.Now()}
	if b, err := os.ReadFile(procStat); err == nil {
		r.cpu = cpuTimesOf(b)
	}
	if b, err := os.ReadFile("/proc/net/dev"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			name, rest, ok := strings.Cut(sc.Text(), ":")
			if !ok || strings.TrimSpace(name) == "lo" {
				continue
			}
			f := strings.Fields(rest)
			if len(f) < 10 {
				continue
			}
			rx, _ := strconv.ParseInt(f[0], 10, 64)
			rxp, _ := strconv.ParseInt(f[1], 10, 64)
			tx, _ := strconv.ParseInt(f[8], 10, 64)
			txp, _ := strconv.ParseInt(f[9], 10, 64)
			r.recv += rx
			r.sent += tx
			r.pktIn += rxp
			r.pktOut += txp
		}
	}
	r.diskRd, r.diskWr = diskCounts()
	return r
}

// diskCounts are the bytes read from and written to the machine's disks
// since it started: the whole disks of /proc/diskstats (those in
// /sys/block that are not loop, RAM, mapper or optical devices).
func diskCounts() (rd, wr int64) {
	b, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return 0, 0
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		name := f[2]
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") ||
			strings.HasPrefix(name, "dm-") || strings.HasPrefix(name, "sr") || strings.HasPrefix(name, "fd") || strings.HasPrefix(name, "md") {
			continue
		}
		if _, err := os.Stat("/sys/block/" + name); err != nil {
			continue // a partition
		}
		sr, _ := strconv.ParseInt(f[5], 10, 64)
		sw, _ := strconv.ParseInt(f[9], 10, 64)
		rd += sr * 512
		wr += sw * 512
	}
	return rd, wr
}

// rates are how fast the processors, the network and the disks went since
// the last reading, which becomes this one. A first reading waits a
// moment for a second.
func (s *sampler) rates() rates {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.last
	if prev.at.IsZero() || time.Since(prev.at) > time.Minute {
		prev = read()
		time.Sleep(250 * time.Millisecond)
	}
	now := read()
	s.last = now
	out := rates{now: now}
	if now.cpu.all > prev.cpu.all {
		// One of them may go back a little, as iowait is known to.
		of := func(a, b uint64) float64 {
			return float64(a-min(a, b)) / float64(now.cpu.all-prev.cpu.all) * 100
		}
		out.cpu, out.steal = of(now.cpu.busy, prev.cpu.busy), of(now.cpu.stolen, prev.cpu.stolen)
	}
	if secs := now.at.Sub(prev.at).Seconds(); secs > 0 {
		per := func(a, b int64) int64 { return max(int64(float64(a-b)/secs), 0) }
		out.send, out.recv = per(now.sent, prev.sent), per(now.recv, prev.recv)
		out.pktOut, out.pktIn = per(now.pktOut, prev.pktOut), per(now.pktIn, prev.pktIn)
		out.diskRead, out.diskWrite = per(now.diskRd, prev.diskRd), per(now.diskWr, prev.diskWr)
	}
	return out
}

// tenths is v with one place after the point.
func tenths(v float64) float64 { return float64(int(v*10)) / 10 }

// System returns the machine's figures now.
func (s *Server) System() SystemView {
	v := SystemView{Time: s.now(), Cores: runtime.NumCPU()}
	rt := s.sampler.rates()
	v.CPU, v.Steal = tenths(rt.cpu), tenths(rt.steal)
	v.Net = Traffic{Sent: rt.now.sent, Received: rt.now.recv, SendRate: rt.send, RecvRate: rt.recv, SendPackets: rt.pktOut, RecvPackets: rt.pktIn}
	v.DiskIO = DiskIO{ReadRate: rt.diskRead, WriteRate: rt.diskWrite}
	v.Load = loadNow()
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
	v.Country, v.Provider = s.whereAmI(v.Addresses)
	return v
}

// whereAmI tells the country and provider of the machine's first public
// address the lists know, or of the address the file names when the
// machine has none (behind a cloud's NAT). What it found for an address is
// kept: the lists are looked up once.
func (s *Server) whereAmI(addresses []string) (country, provider string) {
	var candidates []netip.Addr
	for _, a := range append(slices.Clone(addresses), s.File().Host()) {
		if ip, err := netip.ParseAddr(a); err == nil && publicAddr(ip) {
			candidates = append(candidates, ip)
		}
	}
	s.whereMu.Lock()
	defer s.whereMu.Unlock()
	for _, at := range candidates {
		if s.whereAt == at && s.whereKnown {
			return s.whereCountry, s.whereProvider
		}
		country = s.countries().Of(at)
		if country == "" {
			continue
		}
		nw, ok := s.networkOf(at)
		if ok {
			provider = nw.Name
		}
		// The list of networks comes some minutes after a first start:
		// until it does, look again next time.
		s.whereAt, s.whereKnown = at, ok || s.File().ISPList == ISPListOff
		s.whereCountry, s.whereProvider = country, provider
		return country, provider
	}
	return "", ""
}

// notPublic are blocks that are no one's on the internet: for
// documentation, benchmarks, shared and private networks.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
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
