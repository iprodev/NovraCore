// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// scanned are the addresses a search for clean ones goes through (-scan): so many networks of 256,
// from 198.18.0.0 on, of which the CDN has the 2nd to the one after open, at every address; the others
// answer nothing. To the server's side each of them is one address, .3.
type scanned struct {
	all, open int
	mu        sync.Mutex
	asked     map[uint32]byte // the last byte of the address, by the client's port and the network
}

// ranges are where the client is told to search.
func (s *scanned) ranges() (out []string) {
	for at, left := 0, s.all; left > 0; {
		size := 1
		for size*2 <= left && at%(size*2) == 0 && size < 256 {
			size *= 2
		}
		bits := 24
		for n := size; n > 1; n /= 2 {
			bits--
		}
		out = append(out, fmt.Sprintf("198.%d.%d.0/%d", 18+at/256, at%256, bits))
		at, left = at+size, left-size
	}
	return out
}

func (s *scanned) network(a []byte) int {
	if a[0] != 198 || a[1]&^1 != 18 {
		return -1
	}
	return int(a[1]-18)<<8 | int(a[2])
}

// out has a packet of the client's go to the one address of the network it is to.
func (s *scanned) out(b []byte) {
	if s == nil || len(b) < 40 || b[0]>>4 != 4 || b[9] != 6 {
		return
	}
	n := s.network(b[16:20])
	if n < 1 || n > s.open {
		return
	}
	h := int(b[0]&15) * 4
	s.mu.Lock()
	s.asked[uint32(binary.BigEndian.Uint16(b[h:]))<<16|uint32(n)] = b[19]
	s.mu.Unlock()
	lastByte(b, 16, 3)
}

// in has one to the client come from where it asked; or, if a router says that one of the client's
// went no farther, say so of the address it went to.
func (s *scanned) in(b []byte) {
	if s == nil || len(b) < 28 || b[0]>>4 != 4 {
		return
	}
	h := int(b[0]&15) * 4
	switch {
	case b[9] == 6 && len(b) >= h+20:
		if n := s.network(b[12:16]); n >= 1 && n <= s.open {
			s.mu.Lock()
			last, ok := s.asked[uint32(binary.BigEndian.Uint16(b[h+2:]))<<16|uint32(n)]
			s.mu.Unlock()
			if ok {
				lastByte(b, 12, last)
			}
		}
	case b[9] == 1 && len(b) >= h+8+24 && b[h] == 11:
		q := b[h+8:]
		if n, qh := s.network(q[16:20]), int(q[0]&15)*4; n >= 1 && n <= s.open && len(q) >= qh+4 {
			s.mu.Lock()
			last, ok := s.asked[uint32(binary.BigEndian.Uint16(q[qh:]))<<16|uint32(n)]
			s.mu.Unlock()
			if ok {
				old := binary.BigEndian.Uint16(q[18:])
				oldSum := binary.BigEndian.Uint16(q[10:])
				q[19] = last
				sumOf(q[10:], old, binary.BigEndian.Uint16(q[18:]))
				sumOf(b[h+2:], old, binary.BigEndian.Uint16(q[18:]))
				sumOf(b[h+2:], oldSum, binary.BigEndian.Uint16(q[10:]))
			}
		}
	}
}

// lastByte changes the last byte of the address at at in a packet over TCP, and its sums.
func lastByte(b []byte, at int, to byte) {
	old := binary.BigEndian.Uint16(b[at+2:])
	b[at+3] = to
	now := binary.BigEndian.Uint16(b[at+2:])
	h := int(b[0]&15) * 4
	sumOf(b[10:], old, now)
	sumOf(b[h+16:], old, now)
}

// sumOf has the sum at sum be that of the same with now in the place of old (RFC 1624).
func sumOf(sum []byte, old, now uint16) {
	s := uint32(^binary.BigEndian.Uint16(sum)) + uint32(^old) + uint32(now)
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	binary.BigEndian.PutUint16(sum, ^uint16(s))
}

var scanLine = regexp.MustCompile(`(?m)msg="a search of the CDN".*$`)

// scan has the client search, and says how that went.
func scan(o *options, cl *space, l *line, ca, link, log string) error {
	params, _ := json.Marshal(map[string]any{"ranges": l.scanned.ranges(), "tries": l.scanned.all, "keep": true})
	began := time.Now()
	c, err := cl.start(log, []string{"SSL_CERT_FILE=" + ca, "HOME=" + o.home, "XDG_CONFIG_HOME=" + o.home, "XDG_STATE_HOME=" + o.home, "XDG_CACHE_HOME=" + o.home, "PHONE_SCAN=" + string(params)},
		o.client, "connect", "-v", "-listen", "127.0.0.1:1080", link)
	if err != nil {
		return err
	}
	last := ""
	for last == "" && time.Since(began) < 5*time.Minute {
		time.Sleep(100 * time.Millisecond)
		b, _ := os.ReadFile(log)
		for _, line := range scanLine.FindAllString(string(b), -1) {
			if !strings.Contains(line, "state=searching") && !strings.Contains(line, "state=checking") {
				last = line
			}
		}
	}
	took := time.Since(began)
	time.Sleep(300 * time.Millisecond)
	c.Process.Signal(syscall.SIGTERM)
	c.Wait()
	b, _ := os.ReadFile(log)
	if o.kept != "" {
		os.WriteFile(o.kept, b, 0o644)
	}
	told, n, stopped, _ := o.rule.told(time.Time{})
	_ = told
	fmt.Printf("%-34s %5.1f s  %s  %d connections, %d of them stopped\n", o.name, took.Seconds(), strings.TrimPrefix(last, `msg="a search of the CDN" `), n, stopped)
	return nil
}

// pinged has the page that a way is asked for, to know that it carries, be one of the lab's own, and
// returns run so that the server finds it there.
func pinged(o *options, sv *space, run []string) ([]string, error) {
	hosts := filepath.Join(o.work, "hosts")
	if err := os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"+pageAddr+" connectivitycheck.gstatic.com\n"), 0o644); err != nil {
		return nil, err
	}
	err := sv.in(func() error {
		ln, err := net.Listen("tcp4", pageAddr+":80")
		if err != nil {
			return err
		}
		go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
		return nil
	})
	return append([]string{"unshare", "-m", "sh", "-c", `mount --bind "$1" /etc/hosts && shift && exec "$@"`, "sh", hosts}, run...), err
}
