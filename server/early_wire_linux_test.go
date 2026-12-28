// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// onLoopback is what goes between the ends of the connections to one address of the
// machine's own, as whoever stands between them sees it.
type onLoopback struct {
	mu    sync.Mutex
	conns map[uint16][]seg // by the client's port
}

// seg is a packet: whether it goes to the server's end, its flags, and how much is in it.
type seg struct {
	up    bool
	flags byte
	n     int
	at    time.Duration
}

const (
	flagFIN, flagSYN, flagRST, flagACK = 1, 2, 4, 16
	// segMost is how much one holds at the most: as on a line, not on the loopback.
	segMost = 1400
)

func (s seg) String() string {
	var f []string
	for _, x := range []struct {
		bit  byte
		name string
	}{{flagSYN, "SYN"}, {flagFIN, "FIN"}, {flagRST, "RST"}} {
		if s.flags&x.bit != 0 {
			f = append(f, x.name)
		}
	}
	if s.n > 0 || len(f) == 0 {
		f = append(f, fmt.Sprint(s.n))
	}
	return map[bool]string{true: ">", false: "<"}[s.up] + strings.Join(f, "+")
}

// watchLoopback begins to look at what goes to and from at, until the test is over.
func watchLoopback(t *testing.T, at netip.AddrPort) *onLoopback {
	t.Helper()
	const every = unix.ETH_P_IP<<8&0xff00 | unix.ETH_P_IP>>8
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, every)
	if err != nil {
		t.Skipf("what goes over the loopback cannot be looked at here: %v", err)
	}
	lo, err := net.InterfaceByName("lo")
	if err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: every, Ifindex: lo.Index})
	}
	if err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20)
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 50_000})
	l := &onLoopback{conns: map[uint16][]seg{}}
	done, over := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(done); <-over; unix.Close(fd) })
	began := time.Now()
	go func() {
		defer close(over)
		b := make([]byte, 1<<16)
		for {
			select {
			case <-done:
				return
			default:
			}
			n, from, err := unix.Recvfrom(fd, b, unix.MSG_TRUNC)
			// Each is seen as it goes and as it comes: one of the two is enough.
			if ll, ok := from.(*unix.SockaddrLinklayer); err != nil || !ok || ll.Pkttype != unix.PACKET_HOST || n < 40 || b[9] != unix.IPPROTO_TCP {
				continue
			}
			ip := b[:min(n, len(b))]
			tcp := ip[int(ip[0]&15)*4:]
			src, _ := netip.AddrFromSlice(ip[12:16])
			dst, _ := netip.AddrFromSlice(ip[16:20])
			sport, dport := binary.BigEndian.Uint16(tcp), binary.BigEndian.Uint16(tcp[2:])
			s := seg{up: dst == at.Addr() && dport == at.Port(), flags: tcp[13], n: int(binary.BigEndian.Uint16(ip[2:])) - int(ip[0]&15)*4 - int(tcp[12]>>4)*4, at: time.Since(began)}
			port := sport
			if !s.up {
				if port = dport; src != at.Addr() || sport != at.Port() {
					continue
				}
			}
			l.mu.Lock()
			l.conns[port] = append(l.conns[port], s)
			l.mu.Unlock()
		}
	}()
	return l
}

// packets is how many packets segs are on a line, where one holds no more than segMost: all of
// them, and those with something in them, or that begin it. How many more there are is a
// matter of how soon each end answers.
func packets(segs []seg) (all, full int) {
	for _, s := range segs {
		n := max((s.n+segMost-1)/segMost, 1)
		if all += n; s.n > 0 || s.flags&flagSYN != 0 {
			full += n
		}
	}
	return all, full
}

// What one short connection through a CDN is on the wire, all but the first: TCP's own word
// goes with the hello, the end of TLS with the request that says what it is, the server's
// answer to that is the second to come, and the end is one packet, the client's.
func TestShortConnectionsOnTheWire(t *testing.T) {
	const host = "wire.novra.test"
	for _, tc := range []struct {
		name string
		// stops is after how many packets the network is said to stop one, and takes, how many
		// with something in them it takes to make one: a few more where the machine is slow,
		// as each end waits a moment for the other's next word.
		stops, takes int
	}{{"with the hello of today", 90, 8}, {"with the smaller one", 45, 6}} {
		t.Run(tc.name, func(t *testing.T) {
			port, over := carriesOverShortOnes(t, host, tc.stops)
			p := startPassing(t, "127.0.0.2", host, port, func(p *passing) { p.most, p.stays = segMost, 1500*time.Millisecond })
			at := netip.MustParseAddrPort(p.addr)
			wire := watchLoopback(t, at)
			over(p)
			time.Sleep(100 * time.Millisecond)
			wire.mu.Lock()
			defer wire.mu.Unlock()
			conns := make([][]seg, 0, len(wire.conns))
			for _, c := range wire.conns {
				if len(c) > 0 && c[0].flags&flagSYN != 0 {
					conns = append(conns, c)
				}
			}
			slices.SortFunc(conns, func(a, b []seg) int { return cmp.Compare(a[0].at, b[0].at) })
			if len(conns) < 2*atTheEnd {
				t.Fatalf("%d connections were seen", len(conns))
			}
			t.Logf("the first: %v", conns[0][:min(len(conns[0]), 24)])
			t.Logf("one after: %v", conns[len(conns)/2])
			var made, ended, bare, most int
			for _, c := range conns[1:] {
				// The answers that came: to the hello, and to the request.
				answers, was, all, full := 0, true, 0, 0
				for i, s := range c {
					if s.n > 0 {
						if !s.up && was {
							answers++
						}
						was = s.up
					}
					if answers == 2 {
						all, full = packets(c[:i+1])
						break
					}
				}
				if all == 0 {
					continue // on its way as the session ended
				}
				if c[2].up && c[2].n == 0 {
					bare++ // TCP's own word went by itself
				}
				if most = max(most, all); full <= tc.takes {
					made++
				}
				end := slices.IndexFunc(c, func(s seg) bool { return s.flags&(flagFIN|flagRST) != 0 })
				if end == len(c)-1 && c[end].up && c[end].flags&flagRST != 0 {
					ended++
				}
			}
			n := len(conns) - 1
			t.Logf("%d of %d took %d packets with something in them to be made, and none more than %d of all; TCP's own word went by itself on %d; %d ended with one packet", made, n, tc.takes, most, bare, ended)
			if made < n/3 || ended < n*8/10-atTheEnd/2 || bare > n/3 {
				t.Error("they are not as they are meant")
			}
		})
	}
}

// segmentsOf has what comes to a listener go in segments of at most so many bytes, and what
// it sends.
func segmentsOf(most int) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) (err error) {
		if most > 0 {
			c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, most) })
		}
		return err
	}
}
