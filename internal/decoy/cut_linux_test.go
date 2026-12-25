// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/tlsfrag"
)

// tap keeps the first thing written to a connection: the ClientHello, as it is
// meant.
type tap struct {
	net.Conn
	hello []byte
}

func (t *tap) Write(b []byte) (int, error) {
	if t.hello == nil {
		t.hello = bytes.Clone(b)
	}
	return t.Conn.Write(b)
}

// message is the handshake message in the records of TLS in b, and how many
// records it is in.
func message(b []byte) (msg []byte, records int) {
	for len(b) >= 5 && b[0] == 0x16 {
		n := int(binary.BigEndian.Uint16(b[3:]))
		if len(b) < 5+n {
			break
		}
		msg, b, records = append(msg, b[5:5+n]...), b[5+n:], records+1
		if len(msg) >= 4 && len(msg) >= 4+int(msg[1])<<16|int(msg[2])<<8|int(msg[3]) {
			break
		}
	}
	return msg, records
}

// What a filter on the way sees of a ClientHello in two pieces: with a split,
// two bytes alone in the first packet; with two records, one of them in each of
// two packets; and in disorder the message's beginning last, the name whole in no
// packet. The server has the message that was meant each time, over IPv4 and
// IPv6, and it takes no longer, but for the disorder's round trip.
func TestAClientHelloInTwoPieces(t *testing.T) {
	const name = "hidden.example.test"
	r := newRoad(t, 12, 5)
	cert, roots := certificate(t, name)
	usual := map[string]time.Duration{}
	for _, network := range []string{"tcp4", "tcp6"} {
		far := farIP
		if network == "tcp6" {
			if far = farIP6; r.near.no6 {
				t.Log("no IPv6 here")
				continue
			}
		}
		var ln net.Listener
		var err error
		r.far.in(t, func() { ln, err = net.Listen(network, net.JoinHostPort(far, "443")) })
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
					io.Copy(s, s)
				}()
			}
		}()
		for _, form := range []struct {
			name  string
			with  func(c *net.TCPConn) net.Conn
			trips float64 // more than as it is, at the most
			// check looks at what the filter saw first, by the order it
			// came in; hello is what was meant, at is where each begins.
			check func(t *testing.T, hello []byte, seen []packet, at []int)
		}{
			{"as it is", func(c *net.TCPConn) net.Conn { return c }, 0, func(t *testing.T, hello []byte, seen []packet, at []int) {
				if got := readName(hello); got != name {
					t.Errorf("the filter reads %q in it", got)
				}
			}},
			{"split", func(c *net.TCPConn) net.Conn { return decoy.Split(c, 2) }, 0.5, func(t *testing.T, hello []byte, seen []packet, at []int) {
				if len(seen[0].payload) != 2 || at[0] != 0 || at[1] != 2 {
					t.Errorf("the first packet has %d bytes, and the second begins at %d", len(seen[0].payload), at[1])
				}
			}},
			{"records", func(c *net.TCPConn) net.Conn { return decoy.Records(c, 5) }, 0.5, func(t *testing.T, hello []byte, seen []packet, at []int) {
				if want := append([]byte{0x16, hello[1], hello[2], 0, 5}, hello[5:10]...); !bytes.Equal(seen[0].payload, want) || at[1] != 10 || seen[1].payload[0] != 0x16 {
					t.Errorf("the first packet has %x, and the second begins at %d with %x", seen[0].payload, at[1], seen[1].payload[:5])
				}
				if got := readName(seen[0].payload); got != "" {
					t.Errorf("the filter reads %q in the first record", got)
				}
			}},
			{"disorder", func(c *net.TCPConn) net.Conn { return decoy.Disorder(c) }, 2, func(t *testing.T, hello []byte, seen []packet, at []int) {
				// What the message begins with, one packet, comes last, the
				// second piece ahead of it.
				_, cut, _ := tlsfrag.NameAt(hello[5:])
				if slices.Index(at, 0) != len(at)-1 || !slices.Contains(at, 5+cut) {
					t.Errorf("cut at %d, it came to the filter in this order: %v", 5+cut, at)
				}
				for i, p := range seen {
					if bytes.Contains(p.payload, []byte(name)) {
						t.Errorf("packet %d has the whole name", i)
					}
				}
			}},
		} {
			// Chrome's has its parts in another order each time, and the name in
			// its first packet or behind it: either is looked at.
			var near, behind bool
			for i := 0; i < 2 || i < 40 && form.name == "disorder" && !(near && behind); i++ {
				fp := carrier.FingerprintChrome
				if i == 1 {
					fp = carrier.FingerprintSafari
				}
				what := network + ", " + form.name + ", " + string(fp)
				var mu sync.Mutex
				var seen, came []packet
				up := func(p packet, to *[]packet) {
					mu.Lock()
					defer mu.Unlock()
					if p.up && len(p.payload) > 0 {
						*to = append(*to, p)
					}
				}
				r.watch(func(p packet) bool { up(p, &seen); return true }, func(p packet) { up(p, &came) })
				var raw net.Conn
				// How it is sent again is for the system to say, and this is what
				// most have, phones too.
				r.near.in(t, func() {
					d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) (err error) {
						cerr := c.Control(func(fd uintptr) {
							err = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "cubic")
						})
						return errors.Join(cerr, err)
					}}
					raw, err = d.Dial(network, net.JoinHostPort(far, "443"))
				})
				if err != nil {
					t.Fatal(err)
				}
				c := form.with(raw.(*net.TCPConn))
				meant := &tap{Conn: c}
				began := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				conn, _, err := carrier.Options{Roots: roots, Fingerprint: fp}.HandshakeTLS(ctx, meant, name, []string{"http/1.1"})
				cancel()
				if err != nil {
					t.Errorf("%s: %v", what, err)
					raw.Close()
					continue
				}
				took := time.Since(began)
				mu.Lock()
				// The end of the connection before may still be on the road.
				port := raw.LocalAddr().(*net.TCPAddr).AddrPort().Port()
				another := func(p packet) bool { return p.src.Port() != port }
				seen, came = slices.DeleteFunc(seen, another), slices.DeleteFunc(came, another)
				first := seen[0].seq
				for _, p := range seen {
					if int32(p.seq-first) < 0 {
						first = p.seq
					}
				}
				// All of the hello that the filter saw, and what came, put
				// together by its place.
				size := len(meant.hello)
				if form.name == "records" {
					size += 5
				}
				var hello []packet
				var at []int
				for _, p := range seen {
					if o := int(p.seq - first); o < size {
						hello, at = append(hello, p), append(at, o)
					}
				}
				whole := make([]byte, size)
				for _, p := range came {
					if o := int(p.seq - first); o < size {
						copy(whole[o:], p.payload)
					}
				}
				mu.Unlock()
				want, _ := message(meant.hello)
				if got, n := message(whole); !bytes.Equal(got, want) || n != map[bool]int{false: 1, true: 2}[form.name == "records"] {
					t.Errorf("%s: a message of %d bytes came in %d records, and one of %d was meant", what, len(got), n, len(want))
				}
				t.Run(what, func(t *testing.T) { form.check(t, meant.hello, hello, at) })
				trip := 2 * r.delay
				if form.name == "as it is" {
					usual[network+string(fp)] = took
				} else if more := took - usual[network+string(fp)]; more > time.Duration(form.trips*float64(trip))+10*time.Millisecond {
					t.Errorf("%s: it took %v more, over a round trip of %v", what, more, trip)
				}
				if d, ok := c.(*decoy.Conn); ok && d.AsItIs() != nil {
					t.Errorf("%s: it went as it is: %v", what, d.AsItIs())
				}
				if _, cut, _ := tlsfrag.NameAt(meant.hello[5:]); fp == carrier.FingerprintChrome {
					near, behind = near || cut < 1200, behind || cut > 1500
				}
				t.Logf("%s: the handshake took %v; the filter saw pieces of %v", what, took.Round(time.Millisecond), func() (out []int) {
					for _, p := range hello {
						out = append(out, len(p.payload))
					}
					return out
				}())
				conn.Close()
			}
		}
	}
}
