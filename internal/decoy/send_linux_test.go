// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/sockmark"
)

// road is a network of its own between two namespaces, through routers that
// each packet loses one of its hops at: hops of them on the way to the far
// end. seen is told of what passes the filter, at the router filterAt.
type road struct {
	near, far      *space
	hops, filterAt int
	delay          time.Duration

	mu   sync.Mutex
	seen func(p packet) (pass bool)
	came func(p packet) // what reaches the far end
}

// packet is one of TCP's on the road.
type packet struct {
	up       bool
	ttl      int
	src, dst netip.AddrPort
	seq, ack uint32
	flags    byte
	payload  []byte
}

// space is a network namespace and the device that is its way out.
type space struct {
	ns, tun *os.File
	no6     bool // the system has no IPv6
}

// in runs fn on a thread of the namespace, which is not used again.
func (s *space) in(t testing.TB, fn func()) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		err := unix.Setns(int(s.ns.Fd()), unix.CLONE_NEWNET)
		if err == nil {
			fn()
		}
		done <- err
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func newSpace(t testing.TB, addrs ...string) *space {
	t.Helper()
	s := &space{}
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		done <- s.set(addrs)
	}()
	if err := <-done; err != nil {
		t.Skipf("a network namespace of its own: %v", err)
	}
	t.Cleanup(func() { s.tun.Close(); s.ns.Close() })
	return s
}

func (s *space) set(addrs []string) error {
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return err
	}
	var err error
	if s.ns, err = os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid())); err != nil {
		return err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	var ifr [40]byte
	copy(ifr[:], "road0")
	*(*uint16)(unsafe.Pointer(&ifr[16])) = unix.IFF_TUN | unix.IFF_NO_PI
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		return e
	}
	s.tun = os.NewFile(uintptr(fd), "tun")
	dev, err := netlink.LinkByName("road0")
	if err != nil {
		return err
	}
	for _, a := range addrs {
		addr, err := netlink.ParseAddr(a)
		if err != nil {
			return err
		}
		if addr.IP.To4() == nil {
			addr.Flags = unix.IFA_F_NODAD
		}
		if err := netlink.AddrAdd(dev, addr); err != nil {
			if addr.IP.To4() != nil {
				return err
			}
			s.no6 = true
		}
	}
	if err := netlink.LinkSetUp(dev); err != nil {
		return err
	}
	for _, all := range []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}} {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: dev.Attrs().Index, Dst: all, Scope: netlink.SCOPE_LINK}); err != nil && all.IP.To4() != nil {
			return err
		}
	}
	return nil
}

const (
	nearIP, farIP   = "192.0.2.2", "203.0.113.1"
	nearIP6, farIP6 = "2001:db8:1::2", "2001:db8:2::1"
)

func newRoad(t testing.TB, hops, filterAt int) *road {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	r := &road{hops: hops, filterAt: filterAt, delay: 20 * time.Millisecond}
	r.near, r.far = newSpace(t, nearIP+"/24", nearIP6+"/64"), newSpace(t, farIP+"/24", farIP6+"/64")
	go r.carry(r.near.tun, r.far.tun, true)
	go r.carry(r.far.tun, r.near.tun, false)
	return r
}

func (r *road) watch(seen func(packet) bool, came func(packet)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen, r.came = seen, came
}

// takes has a packet take so long, one way.
func (r *road) takes(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.delay = d
}

func (r *road) carry(from, to *os.File, up bool) {
	type item struct {
		at time.Time
		b  []byte
	}
	q := make(chan item, 1024)
	go func() {
		for it := range q {
			time.Sleep(time.Until(it.at))
			to.Write(it.b)
		}
	}()
	defer close(q)
	for {
		b := make([]byte, 65536)
		n, err := from.Read(b)
		if err != nil {
			return
		}
		b = b[:n]
		p, ok := parse(b)
		if !ok {
			continue
		}
		p.up = up
		r.mu.Lock()
		seen, came, delay := r.seen, r.came, r.delay
		r.mu.Unlock()
		if !up {
			if seen == nil || seen(p) {
				q <- item{time.Now().Add(delay), b}
			}
			continue
		}
		if p.ttl > r.filterAt && seen != nil && !seen(p) || p.ttl <= r.hops {
			continue
		}
		if came != nil {
			came(p)
		}
		q <- item{time.Now().Add(delay), b}
	}
}

// over has the near end, which sent p, over IPv4, told that the connection is over as a filter
// tells it: with a reset of its own, in the far end's name.
func (r *road) over(p packet) {
	b := make([]byte, 40)
	ip, tcp := b[:20], b[20:]
	b[0], b[8], b[9] = 4<<4|5, 64, unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(ip[2:], uint16(len(b)))
	from, to := p.dst.Addr().As4(), p.src.Addr().As4()
	copy(ip[12:], from[:])
	copy(ip[16:], to[:])
	binary.BigEndian.PutUint16(ip[10:], sumOf(ip, 0))
	binary.BigEndian.PutUint16(tcp, p.dst.Port())
	binary.BigEndian.PutUint16(tcp[2:], p.src.Port())
	binary.BigEndian.PutUint32(tcp[4:], p.ack)
	binary.BigEndian.PutUint32(tcp[8:], p.seq+uint32(len(p.payload)))
	tcp[12], tcp[13] = 5<<4, 4|16 // RST and ACK
	binary.BigEndian.PutUint16(tcp[16:], sumOf(append(slices.Clone(ip[12:20]), tcp...), unix.IPPROTO_TCP+uint32(len(tcp))))
	r.near.tun.Write(b)
}

// sumOf is the Internet checksum of b, and and.
func sumOf(b []byte, and uint32) uint16 {
	for ; len(b) >= 2; b = b[2:] {
		and += uint32(binary.BigEndian.Uint16(b))
	}
	for and > 0xffff {
		and = and>>16 + and&0xffff
	}
	return ^uint16(and)
}

func parse(b []byte) (p packet, ok bool) {
	var tcp []byte
	switch {
	case len(b) >= 40 && b[0]>>4 == 4 && b[9] == unix.IPPROTO_TCP:
		p.ttl, tcp = int(b[8]), b[int(b[0]&15)*4:]
		p.src, p.dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:])), 0), netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:])), 0)
	case len(b) >= 60 && b[0]>>4 == 6 && b[6] == unix.IPPROTO_TCP:
		p.ttl, tcp = int(b[7]), b[40:]
		p.src, p.dst = netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:])), 0), netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[24:])), 0)
	default:
		return p, false
	}
	p.src, p.dst = netip.AddrPortFrom(p.src.Addr(), binary.BigEndian.Uint16(tcp)), netip.AddrPortFrom(p.dst.Addr(), binary.BigEndian.Uint16(tcp[2:]))
	p.seq, p.ack, p.flags = binary.BigEndian.Uint32(tcp[4:]), binary.BigEndian.Uint32(tcp[8:]), tcp[13]
	p.payload = bytes.Clone(tcp[int(tcp[12]>>4)*4:])
	return p, true
}

// The decoy is seen on the way and never arrives; what it stood for does, in
// its place.
func TestSend(t *testing.T) {
	r := newRoad(t, 12, 5)
	real, fake := bytes.Repeat([]byte("what is meant "), 120), bytes.Repeat([]byte("what is seen "), 40)
	for _, tc := range []struct{ network, far string }{{"tcp4", farIP}, {"tcp6", farIP6}} {
		if tc.network == "tcp6" && r.near.no6 {
			t.Log("no IPv6 here")
			continue
		}
		var ln net.Listener
		var err error
		r.far.in(t, func() { ln, err = net.Listen(tc.network, net.JoinHostPort(tc.far, "443")) })
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		got := make(chan []byte, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			b := make([]byte, len(real))
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, _ := io.ReadFull(c, b)
			got <- b[:n]
			io.Copy(c, c)
		}()
		var mu sync.Mutex
		var seen, came [][]byte
		r.watch(func(p packet) bool {
			if p.up && len(p.payload) > 0 {
				mu.Lock()
				seen = append(seen, p.payload)
				mu.Unlock()
			}
			return true
		}, func(p packet) {
			if len(p.payload) > 0 {
				mu.Lock()
				came = append(came, p.payload)
				mu.Unlock()
			}
		})
		var c net.Conn
		r.near.in(t, func() { c, err = net.Dial(tc.network, net.JoinHostPort(tc.far, "443")) })
		if err != nil {
			t.Fatalf("%s: %v", tc.network, err)
		}
		began := time.Now()
		if err := decoy.Send(c.(*net.TCPConn), real, fake, 10, nil); err != nil {
			t.Fatalf("%s: %v", tc.network, err)
		}
		went := time.Since(began)
		if b := <-got; !bytes.Equal(b, real) {
			t.Errorf("%s: %d bytes came: %.60q", tc.network, len(b), b)
		}
		t.Logf("%s: sent in %v, all there after %v", tc.network, went, time.Since(began))
		if _, err := c.Write([]byte("after")); err != nil {
			t.Error(err)
		}
		b := make([]byte, 5)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "after" {
			t.Errorf("%s: %q, %v", tc.network, b, err)
		}
		n, all, ok := decoy.Again(c.(*net.TCPConn))
		mu.Lock()
		if len(seen) == 0 || !bytes.Equal(seen[0], fake) {
			t.Errorf("%s: seen first: %.40q", tc.network, seen)
		}
		for _, b := range came {
			if bytes.Contains(b, []byte("seen")) {
				t.Errorf("%s: the decoy arrived", tc.network)
			}
		}
		t.Logf("%s: %d packets seen, %d came; sent again %d, all acknowledged %v, %v", tc.network, len(seen), len(came), n, all, ok)
		mu.Unlock()
		c.Close()
	}
}

// certificate is one for name, and what trusts it.
func certificate(t testing.TB, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(nil)
	leaf, _ := x509.ParseCertificate(der)
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// readName is the name a filter reads in a packet: that of the ClientHello it
// holds; "" where it holds none that is whole.
func readName(b []byte) string {
	near, far := net.Pipe()
	defer far.Close()
	go func() { near.Write(b); near.Close() }()
	name, seen := "", errors.New("seen")
	tls.Server(readOnly{far}, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		name = h.ServerName
		return nil, seen
	}}).Handshake()
	return name
}

type readOnly struct{ net.Conn }

func (readOnly) Write(b []byte) (int, error) { return len(b), nil }

// Over a TLS connection to a server that is asked for by a name of its own the
// filter reads the decoy's; with an urgent byte, none; and as it is, the
// server's. The server reads its own each time.
func TestAFilterReadsAnotherName(t *testing.T) {
	const real, seenName = "hidden.example.test", "seen.example.test"
	r := newRoad(t, 12, 5)
	cert, roots := certificate(t, real)
	var ln net.Listener
	var err error
	r.far.in(t, func() { ln, err = net.Listen("tcp4", farIP+":443") })
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	asked := make(chan string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
					asked <- h.ServerName
					return nil, nil
				}})
				io.Copy(s, s)
			}()
		}
	}()
	// Measured as the engine does, with its own dialer; and with one that does nothing else.
	for _, d := range []*net.Dialer{sockmark.Dialer(), {}} {
		reach := decoy.ReachOf(d, "tcp4", farIP+":443")
		n, err := decoy.DistanceWith(context.Background(), 40*time.Millisecond, func(ctx context.Context, ttl int) (c net.Conn, err error) {
			r.near.in(t, func() { c, err = reach(ctx, ttl) })
			return c, err
		})
		if n != 13 || err != nil {
			// Twelve take one each, and the far end is reached with one left.
			t.Fatalf("the server is %d routers away, %v", n, err)
		}
	}
	fake := func(most int) ([]byte, error) { return carrier.HelloFor(seenName, most) }
	inside, err := fake(600)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		form func(c *net.TCPConn) net.Conn
		sees string
		fp   carrier.Fingerprint
		// inside is in the ClientHello.
		inside []byte
	}{
		{"as it is", func(c *net.TCPConn) net.Conn { return c }, real, carrier.FingerprintSafari, nil},
		{"a decoy", func(c *net.TCPConn) net.Conn { return decoy.Client(c, fake, 11) }, seenName, carrier.FingerprintChrome, nil},
		{"a decoy, before a short hello", func(c *net.TCPConn) net.Conn { return decoy.Client(c, fake, 11) }, seenName, carrier.FingerprintSafari, nil},
		{"a decoy inside the message", func(c *net.TCPConn) net.Conn { return decoy.Inside(c, inside, 1) }, seenName, carrier.FingerprintChrome, inside},
		{"a decoy inside a short message, through four routers", func(c *net.TCPConn) net.Conn { return decoy.Inside(c, inside, 4) }, seenName, carrier.FingerprintSafari, inside},
		{"a decoy that is not inside", func(c *net.TCPConn) net.Conn { return decoy.Inside(c, inside, 1) }, real, carrier.FingerprintSafari, nil},
		{"an urgent byte", func(c *net.TCPConn) net.Conn { return decoy.Urgent(c) }, "", carrier.FingerprintSafari, nil},
		{"a decoy that cannot be made", func(c *net.TCPConn) net.Conn {
			return decoy.Client(c, func(int) ([]byte, error) { return nil, errors.New("none") }, 11)
		}, real, carrier.FingerprintSafari, nil},
	} {
		var mu sync.Mutex
		read := map[uint16]string{} // in the first packet with something in it, by its port
		r.watch(func(p packet) bool {
			mu.Lock()
			defer mu.Unlock()
			if _, had := read[p.src.Port()]; p.up && len(p.payload) > 0 && !had {
				read[p.src.Port()] = readName(p.payload)
			}
			return true
		}, func(p packet) {
			if readName(p.payload) == seenName && tc.inside == nil {
				t.Errorf("%s: the decoy arrived", tc.name)
			}
		})
		var raw net.Conn
		r.near.in(t, func() { raw, err = net.Dial("tcp4", farIP+":443") })
		if err != nil {
			t.Fatal(err)
		}
		c := tc.form(raw.(*net.TCPConn))
		began := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, _, err := carrier.Options{Roots: roots, Fingerprint: tc.fp, Inside: tc.inside, NameWithin: decoy.NameWithin}.HandshakeTLS(ctx, c, real, []string{"http/1.1"})
		cancel()
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		took := time.Since(began)
		if name := <-asked; name != real {
			t.Errorf("%s: the server was asked for %q", tc.name, name)
		}
		conn.Write([]byte("hello"))
		b := make([]byte, 5)
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(conn, b); err != nil || string(b) != "hello" {
			t.Errorf("%s: %q, %v", tc.name, b, err)
		}
		mu.Lock()
		if name, did := read[raw.LocalAddr().(*net.TCPAddr).AddrPort().Port()]; !did || name != tc.sees {
			t.Errorf("%s: the filter reads %q, want %q", tc.name, name, tc.sees)
		}
		mu.Unlock()
		if d, ok := c.(*decoy.Conn); ok && arrived(d) && tc.sees == seenName {
			t.Errorf("%s: taken to have arrived", tc.name)
		}
		t.Logf("%s: the handshake took %v", tc.name, took.Round(time.Millisecond))
		conn.Close()
	}

	// One that goes too far arrives, and that is known: also where the connection's first packet
	// was lost, and sent again.
	var raw net.Conn
	var c *decoy.Conn
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, lost := range []bool{false, true} {
		var gone atomic.Bool
		gone.Store(!lost)
		r.watch(func(p packet) bool { return !p.up || p.flags&2 == 0 || gone.Swap(true) }, nil)
		r.near.in(t, func() { raw, err = net.Dial("tcp4", farIP+":443") })
		if err != nil {
			t.Fatal(err)
		}
		c = decoy.Client(raw.(*net.TCPConn), fake, 13)
		if _, _, err := (carrier.Options{Roots: roots}).HandshakeTLS(ctx, c, real, nil); err == nil || !surely(c) {
			t.Errorf("a handshake with a decoy that arrived, the first packet lost: %v: %v, known to have: %v", lost, err, arrived(c))
		}
		if name := <-asked; name != seenName {
			t.Errorf("the server was asked for %q", name)
		}
	}

	// One that is lost did not, though the server refuses what comes in its
	// place, as it would a decoy that is sent again.
	r.watch(nil, nil)
	var refuses net.Listener
	r.far.in(t, func() { refuses, err = net.Listen("tcp4", farIP+":9443") })
	if err != nil {
		t.Fatal(err)
	}
	defer refuses.Close()
	go func() {
		if c, err := refuses.Accept(); err == nil {
			c.Read(make([]byte, 4096))
			c.Write([]byte{0x15, 3, 3, 0, 2, 2, 40}) // an alert: no handshake
			io.Copy(io.Discard, c)
			c.Close()
		}
	}()
	r.near.in(t, func() { raw, err = net.Dial("tcp4", farIP+":9443") })
	if err != nil {
		t.Fatal(err)
	}
	c = decoy.Client(raw.(*net.TCPConn), fake, 11)
	if _, _, err := (carrier.Options{Roots: roots}).HandshakeTLS(ctx, c, real, nil); err == nil || errors.Is(err, unix.ECONNRESET) || arrived(c) {
		t.Errorf("a server that refuses: %v, the decoy taken to have arrived: %v", err, arrived(c))
	}

	// One whose connection a filter resets, for its name, did not.
	reset := make(chan net.Conn, 1)
	r.watch(func(p packet) bool {
		if p.up && len(p.payload) > 0 {
			select {
			case c := <-reset:
				c.(*net.TCPConn).SetLinger(0)
				c.Close()
			default:
			}
			return false
		}
		return true
	}, nil)
	var stops net.Listener
	r.far.in(t, func() { stops, err = net.Listen("tcp4", farIP+":8443") })
	if err != nil {
		t.Fatal(err)
	}
	defer stops.Close()
	go func() {
		if c, err := stops.Accept(); err == nil {
			reset <- c
		}
	}()
	r.near.in(t, func() { raw, err = net.Dial("tcp4", farIP+":8443") })
	if err != nil {
		t.Fatal(err)
	}
	for len(reset) == 0 {
		time.Sleep(time.Millisecond)
	}
	c = decoy.Client(raw.(*net.TCPConn), fake, 11)
	if _, _, err := (carrier.Options{Roots: roots}).HandshakeTLS(ctx, c, real, nil); !errors.Is(err, unix.ECONNRESET) || arrived(c) {
		t.Errorf("a connection that is reset: %v, the decoy taken to have arrived: %v", err, arrived(c))
	}
}

// arrived reports whether the decoy on c is taken to have arrived, and surely, whether that is as
// the server answered it.
func arrived(c *decoy.Conn) bool { it, _ := c.Arrived(); return it }
func surely(c *decoy.Conn) bool  { _, it := c.Arrived(); return it }
