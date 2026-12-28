// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// phones has so many clients download from one server at once, each behind a line of its own,
// every other one of which loses halfLoss of its packets: how many are connected at the end
// and how each fared, and what the server took for it.
func phones(o *options) error {
	work, err := os.MkdirTemp("", "netlab")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	o.work = work
	sv, err := newSpace("203.0.113.254", serverAddr+"/24", siteAddr+"/24", webAddr+"/24", cdnAddr+"/24", pageAddr+"/24", dnsAddr+"/24", probed[0]+"/32", probed[1]+"/32", operatorAddr+"/32")
	if err != nil {
		return fmt.Errorf("the server's network: %w", err)
	}
	mbit := func(v float64) float64 { return v * 1e6 / 8 }
	type phone struct {
		cl     *space
		l      *line
		u      *user
		log    string
		pid    int
		failed error
		stop   func()
	}
	all := make([]*phone, o.phones)
	const first = 10
	for i := range all {
		cl, err := newSpace("192.0.2.1", fmt.Sprintf("192.0.2.%d/24", first+i))
		if err != nil {
			return fmt.Errorf("the network of client %d: %w", i, err)
		}
		loss := o.loss
		if i%2 == 1 {
			loss = o.halfLoss
		}
		l := &line{rule: &rule{flows: map[flowKey]*flowSeen{}}, port53: &port53{}, began: time.Now(),
			up:   pipe{out: sv.tun, q: make(chan item, 4096), delay: o.rtt / 2, rate: mbit(o.up), loss: loss / 100},
			down: pipe{out: cl.tun, q: make(chan item, 4096), delay: o.rtt / 2, rate: mbit(o.down), loss: loss / 100}}
		go l.up.run()
		go l.down.run()
		go l.read(cl.tun, true)
		all[i] = &phone{cl: cl, l: l}
	}
	go func() {
		for {
			b := make([]byte, 2048)
			n, err := sv.tun.Read(b)
			if err != nil {
				return
			}
			if n < 20 || b[0]>>4 != 4 || string(b[16:19]) != string([]byte{192, 0, 2}) {
				continue
			}
			if i := int(b[19]) - first; i >= 0 && i < len(all) {
				all[i].l.pass(b[:n], false, time.Now())
			}
		}
	}()
	if err := sv.in(func() error { return site(true) }); err != nil {
		return fmt.Errorf("the site: %w", err)
	}
	if _, err := startServer(o, sv); err != nil {
		return err
	}
	var wg sync.WaitGroup
	for i, p := range all {
		home := filepath.Join(work, fmt.Sprint("home", i))
		os.MkdirAll(home, 0o700)
		p.log = filepath.Join(work, fmt.Sprint("client", i, ".log"))
		c, err := p.cl.start(p.log, []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home, "XDG_STATE_HOME=" + home, "XDG_CACHE_HOME=" + home}, o.client, "connect", "-v", "-listen", "127.0.0.1:1080", o.links[i])
		if err != nil {
			return err
		}
		p.pid = c.Process.Pid
		p.stop = func() {
			c.Process.Signal(syscall.SIGTERM)
			t := time.AfterFunc(5*time.Second, func() { c.Process.Kill() })
			c.Wait()
			t.Stop()
		}
		wg.Go(func() { p.failed = waitSOCKS(p.cl, o.wait) })
	}
	wg.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), o.lasts)
	defer cancel()
	began, before := time.Now(), cpuOf(o.ran.Process.Pid)
	var clients float64
	for _, p := range all {
		clients -= cpuOf(p.pid)
		if p.failed != nil {
			continue
		}
		p.u = &user{cl: p.cl, began: began, took: map[int]time.Duration{}}
		p.u.big.size, p.u.big.began, p.u.big.each = 1<<40, began, make([]int64, 1)
		wg.Go(func() { p.u.down(ctx, &p.u.big, 0) })
		wg.Go(func() { p.u.live(ctx, false, true) })
	}
	wg.Wait()
	took := time.Since(began).Seconds()
	server := cpuOf(o.ran.Process.Pid) - before
	memory := field(o.ran.Process.Pid, "VmHWM")
	connected, lost := 0, 0
	var kbs, mids, within [2][]float64
	var whole float64
	for i, p := range all {
		clients += cpuOf(p.pid)
		if p.failed != nil {
			p.stop()
			continue
		}
		b, _ := os.ReadFile(p.log)
		lost += strings.Count(string(b), "the connection was lost; connecting again")
		if len(p.u.took) > 0 {
			// It is, where one of the last messages was answered.
			for k := max(0, len(p.u.sent)-8); k < len(p.u.sent); k++ {
				if _, ok := p.u.took[k]; ok {
					connected++
					break
				}
			}
		}
		k := float64(p.u.big.sum) / 1000 / took
		whole += k
		kbs[i%2] = append(kbs[i%2], k)
		var d []float64
		in := 0
		for k := range p.u.sent {
			t, ok := p.u.took[k]
			if !ok {
				t = time.Hour
			} else if t <= inTime {
				in++
			}
			d = append(d, t.Seconds())
		}
		slices.Sort(d)
		if len(d) > 0 {
			mids[i%2], within[i%2] = append(mids[i%2], d[len(d)/2]), append(within[i%2], 100*float64(in)/float64(len(d)))
		}
		p.stop()
	}
	fmt.Printf("%-24s %d of %d clients connected at the end, %d lost their connection meanwhile; %.0f KB/s together, over %.0f s\n", o.name, connected, len(all), lost, whole, took)
	for k, of := range []string{fmt.Sprintf("%g %% lost", o.loss), fmt.Sprintf("%g %% lost", o.halfLoss)} {
		if len(kbs[k]) > 0 {
			slices.Sort(kbs[k])
			slices.Sort(mids[k])
			slices.Sort(within[k])
			fmt.Printf("%-24s %s: each %.0f to %.0f KB/s, %.0f in the middle; messages %.2f s in the middle, the worst client's %.2f s, and %.0f %% within 3 s\n", "", of, kbs[k][0], kbs[k][len(kbs[k])-1], kbs[k][len(kbs[k])/2], mids[k][len(mids[k])/2], mids[k][len(mids[k])-1], within[k][0])
		}
	}
	fmt.Printf("%-24s the server: %.1f s of a processor, %.1f for each GB, and %d MB of memory at the most; the clients together %.1f s\n", "", server, server/(whole*took/1e6), memory/1000, clients)
	if o.keptServer != "" {
		sb, _ := os.ReadFile(filepath.Join(work, "server.log"))
		os.WriteFile(o.keptServer, sb, 0o644)
	}
	return nil
}

// field is a number of kB in what the kernel says of a process.
func field(pid int, name string) int {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for l := range strings.SplitSeq(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, name+":"); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")))
			return n
		}
	}
	return 0
}
