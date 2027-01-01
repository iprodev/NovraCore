// SPDX-License-Identifier: AGPL-3.0-or-later

package netstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const testMTU = 1280

// addrs parses addresses.
func addrs(list ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range list {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// pair returns two stacks whose interfaces are joined: what one sends, the
// other receives, unless drop says otherwise for a packet from the first
// to the second. The second has 10.0.0.2 and fd00::2; the first has the
// addresses given, and looks names up at the resolvers given.
func pair(t *testing.T, first, resolvers []string, drop func(packet []byte) bool) (a, b *Stack) {
	t.Helper()
	a, err := New(addrs(first...), addrs(resolvers...), testMTU)
	if err != nil {
		t.Fatal(err)
	}
	b, err = New([]netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fd00::2")}, nil, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	carry := func(from, to *Stack, drop func([]byte) bool) {
		packet := make([]byte, testMTU)
		for {
			n, err := from.ReadPacket(packet)
			if err != nil {
				return
			}
			if n > testMTU {
				t.Errorf("a packet of %d bytes on an interface with an MTU of %d", n, testMTU)
			}
			if drop == nil || !drop(packet[:n]) {
				to.WritePacket(packet[:n])
			}
		}
	}
	go carry(a, b, drop)
	go carry(b, a, nil)
	t.Cleanup(func() {
		a.Close()
		b.Close()
	})
	return a, b
}

// sink accepts streams on the stack's port 80 and reports the SHA-256 of
// what each carried, once its sender is done.
func sink(t *testing.T, s *Stack) <-chan [sha256.Size]byte {
	t.Helper()
	ln, err := s.ListenTCP(netip.MustParseAddrPort("10.0.0.2:80"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sums := make(chan [sha256.Size]byte, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				h := sha256.New()
				io.Copy(h, conn)
				sums <- [sha256.Size]byte(h.Sum(nil))
			}()
		}
	}()
	return sums
}

func TestStreamsAndDatagrams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, b := pair(t, []string{"10.0.0.1", "fd00::1"}, nil, nil)
	sums := sink(t, b)

	// A stream, with more than a few packets' worth.
	sent := make([]byte, 1<<20)
	rand.Read(sent)
	conn, err := a.DialContext(ctx, "tcp", "10.0.0.2:80")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(sent); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	select {
	case got := <-sums:
		if got != sha256.Sum256(sent) {
			t.Error("the far end got something else than was sent")
		}
	case <-ctx.Done():
		t.Fatal("the stream did not arrive")
	}

	// Datagrams, over both families.
	for _, local := range []string{"10.0.0.2:7", "[fd00::2]:7"} {
		echo, err := b.ListenUDP(netip.MustParseAddrPort(local))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := echo.ReadFrom(buf)
				if err != nil {
					return
				}
				echo.WriteTo(bytes.ToUpper(buf[:n]), from)
			}
		}()
		pc, err := a.DialContext(ctx, "udp", local)
		if err != nil {
			t.Fatal(err)
		}
		pc.SetDeadline(time.Now().Add(5 * time.Second))
		pc.Write([]byte("ping"))
		buf := make([]byte, 16)
		if n, err := pc.Read(buf); err != nil || string(buf[:n]) != "PING" {
			t.Errorf("echo from %s: %q, %v", local, buf[:n], err)
		}
		pc.Close()
		echo.Close()
	}

	// Nothing listens on port 81: the stream is refused, not left to
	// wait, and the refusal is known for one: it is the far end's answer,
	// which whoever watches the tunnel wants to tell from silence.
	if conn, err := a.DialContext(ctx, "tcp", "10.0.0.2:81"); err == nil {
		conn.Close()
		t.Error("connected to a port nothing listens on")
	} else if transport.CodeOf(err) != transport.DialConnectionRefused {
		t.Errorf("a refused stream: %v (%s)", err, transport.CodeOf(err))
	}
	// Silence is a timeout.
	brief, enough := context.WithTimeout(ctx, 300*time.Millisecond)
	_, silence := a.DialContext(brief, "tcp", "10.0.0.77:80")
	enough()
	if err := silence; transport.CodeOf(err) != transport.DialTimeout {
		t.Errorf("a stream to nobody: %v (%s)", err, transport.CodeOf(err))
	}
	for text, want := range map[string]transport.DialCode{
		"connection was refused": transport.DialConnectionRefused,
		"no route":               transport.DialNetworkUnreachable,
		"operation timed out":    transport.DialTimeout,
		"endpoint is closed":     transport.DialGeneralFailure,
	} {
		if got := transport.CodeOf(dialError(&net.OpError{Op: "connect", Net: "tcp", Err: errors.New(text)})); got != want {
			t.Errorf("%q is taken for %s", text, got)
		}
	}
	for _, address := range []string{"10.0.0.2", "10.0.0.2:http", "10.0.0.2:70000"} {
		if conn, err := a.DialContext(ctx, "tcp", address); err == nil {
			conn.Close()
			t.Errorf("connected to %q", address)
		}
	}
	if _, err := a.DialContext(ctx, "sctp", "10.0.0.2:80"); err == nil {
		t.Error("dialled over a network that is neither tcp nor udp")
	}

	// What is not an IP packet is dropped without harm.
	for _, junk := range [][]byte{nil, {}, {0x00}, {0x50, 1, 2, 3}, bytes.Repeat([]byte{0x45}, 20), bytes.Repeat([]byte{0x60}, 7)} {
		a.WritePacket(junk)
	}

	// A closed stack gives no more packets and connects nothing.
	a.Close()
	a.Close()
	if _, err := a.ReadPacket(make([]byte, testMTU)); !errors.Is(err, os.ErrClosed) {
		t.Errorf("reading from a closed stack: %v", err)
	}
	a.WritePacket(bytes.Repeat([]byte{0x45}, 20))
	short, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if conn, err := a.DialContext(short, "tcp", "10.0.0.2:80"); err == nil {
		conn.Close()
		t.Error("connected from a closed stack")
	}
}

func TestHowTCPFindsLoss(t *testing.T) {
	// The reasons are with the options in New; this holds them in place.
	s, err := New([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var recovery tcpip.TCPRecovery
	if err := s.stack.TransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil || recovery != 0 {
		t.Errorf("loss detection %#x, %v: want RACK off", recovery, err)
	}
	var sack tcpip.TCPSACKEnabled
	if err := s.stack.TransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil || !bool(sack) {
		t.Errorf("selective acknowledgements %v, %v: want them on", sack, err)
	}
}

// TestAShortQueue sends a stream through what a tunnel is to the stack: a
// queue that holds a few packets, drops what does not fit, and empties at
// its own pace.
func TestAShortQueue(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, err := New([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	queue := make(chan []byte, 32)
	go func() {
		defer close(queue)
		for {
			packet := make([]byte, testMTU)
			n, err := a.ReadPacket(packet)
			if err != nil {
				return
			}
			select {
			case queue <- packet[:n]:
			default: // no room: the packet is lost
			}
		}
	}()
	go func() {
		for packet := range queue {
			time.Sleep(300 * time.Microsecond)
			b.WritePacket(packet)
		}
	}()
	go func() {
		packet := make([]byte, testMTU)
		for {
			n, err := b.ReadPacket(packet)
			if err != nil {
				return
			}
			a.WritePacket(packet[:n])
		}
	}()
	sums := sink(t, b)

	sent := make([]byte, 300<<10)
	rand.Read(sent)
	conn, err := a.DialContext(ctx, "tcp", "10.0.0.2:80")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := conn.Write(sent); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	select {
	case got := <-sums:
		if got != sha256.Sum256(sent) {
			t.Error("the far end got something else than was sent")
		}
	case <-ctx.Done():
		t.Fatal("the stream did not get through the queue")
	}
	t.Logf("%d KiB through a queue of %d packets in %v", len(sent)>>10, cap(queue), time.Since(start).Round(time.Millisecond))
}

// tcpSegment returns what there is to know of a packet that is a TCP
// segment over IPv4: where its data begins in the stream, how much there
// is, and its flags.
func tcpSegment(packet []byte) (seq uint32, size int, flags byte, ok bool) {
	if len(packet) < 40 || packet[0]>>4 != 4 || packet[9] != 6 {
		return 0, 0, 0, false
	}
	segment := packet[int(packet[0]&15)*4:]
	return binary.BigEndian.Uint32(segment[4:]), len(segment) - int(segment[12]>>4)*4, segment[13], true
}

// TestTheEndOfAStreamIsLost is about the loss that is hardest on a sender:
// the last of what it sent, after which no acknowledgement comes to tell
// it that anything is missing. Only its timer brings the stream back.
func TestTheEndOfAStreamIsLost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const total = 300 << 10

	// The last eight segments' worth of the stream is dropped the first
	// time it is sent, whatever segments it is sent in; what is sent
	// again gets through.
	var mu sync.Mutex
	var first uint32 // the sequence number of the stream's first byte
	var started bool
	seen := map[uint32]bool{}
	dropped := 0
	drop := func(packet []byte) bool {
		seq, size, flags, ok := tcpSegment(packet)
		if !ok {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if flags&0x02 != 0 { // SYN
			first, started = seq+1, true
			return false
		}
		if !started || size == 0 || seq+uint32(size)-first <= total-8*1200 || seen[seq] {
			return false
		}
		seen[seq] = true
		dropped++
		return true
	}
	a, b := pair(t, []string{"10.0.0.1"}, nil, drop)
	sums := sink(t, b)

	sent := make([]byte, total)
	rand.Read(sent)
	conn, err := a.DialContext(ctx, "tcp", "10.0.0.2:80")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := conn.Write(sent); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	select {
	case got := <-sums:
		if got != sha256.Sum256(sent) {
			t.Error("the far end got something else than was sent")
		}
	case <-ctx.Done():
		t.Fatal("the stream never recovered from losing its end")
	}
	mu.Lock()
	defer mu.Unlock()
	if dropped < 6 {
		t.Errorf("only %d packets were dropped: this did not test what it is for", dropped)
	}
	t.Logf("recovered from %d lost packets at the end of %d KiB in %v", dropped, total>>10, time.Since(start).Round(time.Millisecond))
}

// names answers questions on port 53 of an address of the stack from a
// table of names and their addresses, and counts the questions.
func names(t *testing.T, s *Stack, local string, table map[string][]string) *atomic.Int64 {
	t.Helper()
	conn, err := s.ListenUDP(netip.MustParseAddrPort(local))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	asked := new(atomic.Int64)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			asked.Add(1)
			answers, known := table[q.Name.String()]
			h.Response, h.RecursionAvailable = true, true
			if !known {
				h.RCode = dnsmessage.RCodeNameError
			}
			b := dnsmessage.NewBuilder(nil, h)
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			for _, answer := range answers {
				ip := netip.MustParseAddr(answer)
				rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
				if ip.Is4() && q.Type == dnsmessage.TypeA {
					b.AResource(rh, dnsmessage.AResource{A: ip.As4()})
				} else if ip.Is6() && q.Type == dnsmessage.TypeAAAA {
					b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: ip.As16()})
				}
			}
			if msg, err := b.Finish(); err == nil {
				conn.WriteTo(msg, from)
			}
		}
	}()
	return asked
}

func TestNames(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	table := map[string][]string{
		"site.example.":  {"10.0.0.2"},
		"both.example.":  {"fd00::2", "10.0.0.2"},
		"six.example.":   {"fd00::2"},
		"moved.example.": {"10.0.0.9", "10.0.0.2"}, // nothing has the first address
	}
	// connect dials a name on port 80 with time for two things to be
	// tried, of which the first may not answer.
	connect := func(s *Stack, host string) (net.Conn, error) {
		attempt, stop := context.WithTimeout(ctx, 2*minAttempt+time.Second)
		defer stop()
		return s.DialContext(attempt, "tcp", net.JoinHostPort(host, "80"))
	}

	// A stack with an IPv4 address alone, as a WARP device may have. Of
	// its resolvers the one over IPv6 is out of its reach, and is left
	// alone.
	a, b := pair(t, []string{"10.0.0.1"}, []string{"fd00::2", "10.0.0.2"}, nil)
	asked := names(t, b, "10.0.0.2:53", table)
	unreachable := names(t, b, "[fd00::2]:53", table)
	sink(t, b)
	for _, host := range []string{"site.example", "both.example", "site.example.", "moved.example"} {
		conn, err := connect(a, host)
		if err != nil {
			t.Errorf("%s: %v", host, err)
			continue
		}
		if got := conn.RemoteAddr().String(); got != "10.0.0.2:80" {
			t.Errorf("%s: connected to %s", host, got)
		}
		conn.Close()
	}
	if asked.Load() == 0 || unreachable.Load() != 0 {
		t.Errorf("the resolver in reach was asked %d times, the one out of reach %d times", asked.Load(), unreachable.Load())
	}
	// A name with no address of a family the stack has, and one that
	// does not exist.
	for _, host := range []string{"six.example", "nowhere.example"} {
		conn, err := connect(a, host)
		var dnsErr *net.DNSError
		if err == nil {
			conn.Close()
			t.Errorf("%s: connected", host)
		} else if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Errorf("%s: %v", host, err)
		}
	}

	// A stack with both families reaches a name that has only IPv6, and
	// datagrams go to names too.
	a6, b6 := pair(t, []string{"10.0.0.1", "fd00::1"}, []string{"fd00::2", "10.0.0.2"}, nil)
	first := names(t, b6, "[fd00::2]:53", table)
	second := names(t, b6, "10.0.0.2:53", table)
	ln, err := b6.ListenTCP(netip.MustParseAddrPort("[fd00::2]:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := connect(a6, "six.example")
	if err != nil {
		t.Fatalf("a name with an IPv6 address alone: %v", err)
	}
	if got := conn.RemoteAddr().String(); got != "[fd00::2]:80" {
		t.Errorf("six.example: connected to %s", got)
	}
	conn.Close()
	pc, err := a6.DialContext(ctx, "udp", "site.example:7")
	if err != nil {
		t.Fatal(err)
	}
	if got := pc.RemoteAddr().String(); got != "10.0.0.2:7" {
		t.Errorf("datagrams to site.example go to %s", got)
	}
	pc.Close()
	// The first resolver's word that a name does not exist is final: the
	// second is asked nothing, about that name or the ones before.
	if conn, err := connect(a6, "nowhere.example"); err == nil {
		conn.Close()
		t.Error("connected to a name that does not exist")
	}
	if first.Load() == 0 || second.Load() != 0 {
		t.Errorf("the first resolver was asked %d times, the second %d times", first.Load(), second.Load())
	}

	// A resolver that gives no answer is passed over for the next.
	slow, bs := pair(t, []string{"10.0.0.1"}, []string{"10.0.0.9", "10.0.0.2"}, nil)
	names(t, bs, "10.0.0.2:53", table)
	sink(t, bs)
	start := time.Now()
	conn, err = connect(slow, "site.example")
	if err != nil {
		t.Fatalf("with a first resolver that is not there: %v", err)
	}
	conn.Close()
	if d := time.Since(start); d < minAttempt/2 || d > 2*minAttempt {
		t.Errorf("got past the first resolver in %v", d)
	}

	// Without a resolver in reach a name cannot be looked up, and says
	// so at once; an address needs none.
	for _, resolvers := range [][]string{nil, {"fd00::2"}} {
		lone, _ := pair(t, []string{"10.0.0.1"}, resolvers, nil)
		start := time.Now()
		conn, err := connect(lone, "site.example")
		if err == nil {
			conn.Close()
			t.Errorf("resolvers %v: looked a name up", resolvers)
		} else if time.Since(start) > time.Second {
			t.Errorf("resolvers %v: took %v to say so", resolvers, time.Since(start))
		}
	}
}

func TestTUN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Two stacks joined through the devices a WireGuard implementation
	// would hold, with its room in front of every packet.
	a, err := New([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, testMTU)
	if err != nil {
		t.Fatal(err)
	}
	da, db := a.TUN(), b.TUN()
	const room = 16
	carry := func(from, to tun.Device) {
		bufs := [][]byte{make([]byte, room+testMTU)}
		sizes := make([]int, 1)
		for {
			n, err := from.Read(bufs, sizes, room)
			if err != nil {
				if !errors.Is(err, os.ErrClosed) {
					t.Errorf("reading from a closed device: %v", err)
				}
				return
			}
			if n != 1 {
				t.Errorf("read %d packets", n)
			}
			to.Write([][]byte{bufs[0][:room+sizes[0]]}, room)
		}
	}
	go carry(da, db)
	go carry(db, da)

	if event := <-da.Events(); event != tun.EventUp {
		t.Errorf("first event %v", event)
	}
	if mtu, err := da.MTU(); err != nil || mtu != testMTU {
		t.Errorf("MTU %d, %v", mtu, err)
	}
	if name, err := da.Name(); err != nil || name == "" {
		t.Errorf("name %q, %v", name, err)
	}
	if da.File() != nil || da.BatchSize() != 1 {
		t.Error("a device that claims a file, or batches")
	}

	sums := sink(t, b)
	sent := make([]byte, 200<<10)
	rand.Read(sent)
	conn, err := a.DialContext(ctx, "tcp", "10.0.0.2:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.Write(sent)
	conn.Close()
	select {
	case got := <-sums:
		if got != sha256.Sum256(sent) {
			t.Error("the far end got something else than was sent")
		}
	case <-ctx.Done():
		t.Fatal("the stream did not arrive")
	}

	// Closing the device closes the stack, and may be done twice.
	da.Close()
	da.Close()
	db.Close()
	if _, ok := <-da.Events(); ok {
		t.Error("events after the device was closed")
	}
	if _, err := a.ReadPacket(make([]byte, testMTU)); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the stack of a closed device: %v", err)
	}
}

// A stack waits for a packet from when the first goes that something is to come for, until
// one arrives; and not for one of TCP that only says what came, as the last of a page is.
func TestSinceWhenAStackWaits(t *testing.T) {
	for _, tc := range []struct{ own, to string }{{"10.0.0.1", "10.0.0.2"}, {"fd00::1", "fd00::2"}} {
		var deaf atomic.Bool
		a, b := pair(t, []string{tc.own}, nil, func([]byte) bool { return deaf.Load() })
		var begun atomic.Int32
		a.WhenWaiting(func() { begun.Add(1) })
		if since := a.Waits(); !since.IsZero() {
			t.Errorf("%s: one that sent nothing waits since %v", tc.to, since)
		}

		// A page that comes whole.
		ln, err := b.ListenTCP(netip.AddrPortFrom(netip.MustParseAddr(tc.to), 80))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			io.ReadFull(c, make([]byte, 5))
			c.Write(make([]byte, 100_000))
		}()
		conn, err := a.DialContext(t.Context(), "tcp", net.JoinHostPort(tc.to, "80"))
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte("page?"))
		if _, err := io.ReadFull(conn, make([]byte, 100_000)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
		if since := a.Waits(); !since.IsZero() || begun.Load() < 2 {
			t.Errorf("%s: once the page came it waits since %v; it did %d times", tc.to, since, begun.Load())
		}

		// What gets no answer: since the first went.
		deaf.Store(true)
		before := time.Now()
		conn.Write([]byte("more?"))
		time.Sleep(50 * time.Millisecond)
		after := time.Now()
		conn.Write([]byte("more?"))
		time.Sleep(50 * time.Millisecond)
		since := a.Waits()
		if since.Before(before) || since.After(after) {
			t.Errorf("%s: it waits since %v, and what gets no answer went between %v and %v", tc.to, since, before, after)
		}
		a.WaitAnew()
		if since := a.Waits(); !since.IsZero() {
			t.Errorf("%s: told not to, it waits since %v", tc.to, since)
		}
		udp, err := a.DialContext(t.Context(), "udp", net.JoinHostPort(tc.to, "7"))
		if err != nil {
			t.Fatal(err)
		}
		udp.Write([]byte("word"))
		time.Sleep(50 * time.Millisecond)
		if a.Waits().IsZero() {
			t.Errorf("%s: it does not wait for an answer to a datagram", tc.to)
		}
	}
}
