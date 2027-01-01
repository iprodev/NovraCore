// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/dns/dnsmessage"
)

// silence is a network on which nothing that goes out is answered for a while from the
// client's beginning, and then what is alone let through, or all there is. The resolvers
// inside the country answer all the while, where there are any.
type silence struct {
	mu     sync.Mutex
	till   time.Time
	alone  []string // nil: everything
	inside map[netip.Addr]bool
	calls  map[flowKey]bool // the flows over UDP that began as a call; not, that did not
	asked  int              // of the resolvers inside
}

// passes reports whether a packet goes on.
func (s *silence) passes(b []byte, up bool, now time.Time) bool {
	if s == nil || len(b) < 28 || b[0]>>4 != 4 || b[9] != 6 && b[9] != 17 {
		return true
	}
	h := int(b[0]&15) * 4
	if len(b) < h+8 {
		return true
	}
	src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(b[h:]))
	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), binary.BigEndian.Uint16(b[h+2:]))
	k := flowKey{b[9], src, dst}
	if !up {
		k = flowKey{b[9], dst, src}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inside[k.server.Addr()] {
		if up {
			s.asked++
		}
		return true
	}
	if now.Before(s.till) {
		return false
	}
	if s.alone == nil {
		return true
	}
	to, port := k.server.Addr().String(), k.server.Port()
	what := ""
	switch {
	case to != serverAddr && to != webAddr && !isCDN(to) && port != 53: // a resolver over TLS
	case port == 53:
		what = "dns"
	case isCDN(to) && k.proto == 6:
		what = "cdn"
	case isCDN(to):
		what = "h3"
	case k.proto == 6:
		for _, kind := range []string{"ssh", "reality", "scrambled", "tls"} {
			if strings.HasSuffix(inboundOf(kind)["listen"].(string), fmt.Sprint(":", port)) {
				what = kind
			}
		}
	case port == 3478 || port == 3479:
		what = "webrtc"
	default:
		call, known := s.calls[k]
		if !known && up {
			call = isCall(b[h+8:], false)
			s.calls[k] = call
		}
		if what = "quic"; call {
			what = "stun"
		}
	}
	return slices.Contains(s.alone, what)
}

// insideOf reads the addresses of a list of resolvers.
func insideOf(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	for sc := bufio.NewScanner(f); sc.Scan(); {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if a, err := netip.ParseAddr(strings.TrimSpace(line)); err == nil && a.Is4() && !slices.Contains(out, a.String()) {
			out = append(out, a.String())
		}
	}
	return out, nil
}

// answerInside answers on port 53 of each: with an address for a name of the country's own,
// and for any other as others says, "mute" or "servfail".
func answerInside(addrs []string, others string) error {
	for _, a := range addrs {
		pc, err := net.ListenPacket("udp4", a+":53")
		if err != nil {
			return err
		}
		go func() {
			b := make([]byte, 4096)
			for {
				n, from, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				var p dnsmessage.Parser
				h, err := p.Start(b[:n])
				if err != nil {
					continue
				}
				q, err := p.Question()
				if err != nil {
					continue
				}
				m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: true, RecursionAvailable: true}, Questions: []dnsmessage.Question{q}}
				if strings.HasSuffix(q.Name.String(), ".ir.") {
					m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 9}}}}
				} else if others == "mute" {
					continue
				} else {
					m.RCode = dnsmessage.RCodeServerFailure
				}
				if out, err := m.Pack(); err == nil {
					pc.WriteTo(out, from)
				}
			}
		}()
	}
	return nil
}

// movesNetwork takes the client's machine to another network: its address and the name of
// the network change, and its system tells of it as a phone's does, several times over, and
// a few times before for nothing.
func movesNetwork(o *options, cl *space, c *exec.Cmd, name string) error {
	for range 3 {
		c.Process.Signal(syscall.SIGUSR1)
		time.Sleep(50 * time.Millisecond)
	}
	os.WriteFile(filepath.Join(o.home, "phone", "net"), []byte(name), 0o600)
	err := cl.in(func() error {
		dev, err := netlink.LinkByName("lab0")
		if err != nil {
			return err
		}
		was, _ := netlink.ParseAddr(clientAddr + "/24")
		if err := netlink.AddrDel(dev, was); err != nil {
			return err
		}
		now, _ := netlink.ParseAddr("192.0.2.77/24")
		if err := netlink.AddrAdd(dev, now); err != nil {
			return err
		}
		all := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
		return netlink.RouteReplace(&netlink.Route{LinkIndex: dev.Attrs().Index, Dst: all, Gw: net.ParseIP("192.0.2.1").To4()})
	})
	for range 4 {
		c.Process.Signal(syscall.SIGUSR1)
		time.Sleep(60 * time.Millisecond)
	}
	return err
}

var logRound = regexp.MustCompile(` round=(\d+)`)

// toldSilence says how long the rounds of connecting took, when the client connected after
// the network opened, and what its status said; at is when it was taken to another network.
func toldSilence(o *options, log []byte, began, at time.Time) {
	var rounds []string
	last, first := began, time.Time{}
	for _, line := range strings.Split(string(log), "\n") {
		when, ok := saidAt(line)
		if !ok {
			continue
		}
		switch {
		case strings.Contains(line, `msg="trying again"`):
			n := ""
			if m := logRound.FindStringSubmatch(line); m != nil {
				n = m[1]
			}
			rounds = append(rounds, fmt.Sprintf("%s: %.1f s", n, when.Sub(last).Seconds()))
			last = when
		case strings.Contains(line, `msg="trying a chain"`) && !at.IsZero() && when.After(at) && first.IsZero():
			first = when
		case strings.Contains(line, `msg="the status"`) && strings.Contains(line, "silent=") && !strings.Contains(line, `silent=""`):
			rounds = append(rounds, fmt.Sprintf("the status says %s at %.1f", strings.TrimSpace(line[strings.Index(line, "silent="):]), when.Sub(began).Seconds()))
		case strings.Contains(line, "a name of the country's own was asked"):
			rounds = append(rounds, fmt.Sprintf("asked inside: %s", line[strings.Index(line, "answered="):]))
		case strings.Contains(line, "msg=connected "):
			by := ""
			if m := logChain.FindStringSubmatch(line); m != nil {
				by = m[1]
			}
			rounds = append(rounds, fmt.Sprintf("connected at %.1f, %.1f after it opened, over %s", when.Sub(began).Seconds(), when.Sub(began.Add(o.silentFor)).Seconds(), by))
		}
	}
	fmt.Printf("%-34s %s\n", o.name, strings.Join(rounds, "; "))
	if !at.IsZero() {
		if first.IsZero() {
			fmt.Printf("%-34s on another network at %.1f: nothing was tried after\n", "", at.Sub(began).Seconds())
		} else {
			fmt.Printf("%-34s on another network at %.1f: the next try began %.2f s after\n", "", at.Sub(began).Seconds(), first.Sub(at).Seconds())
		}
	}
	if o.silence != nil {
		o.silence.mu.Lock()
		if n := o.silence.asked; len(o.silence.inside) > 0 {
			fmt.Printf("%-34s the resolvers inside were asked %s times\n", "", strconv.Itoa(n))
		}
		o.silence.mu.Unlock()
	}
}
