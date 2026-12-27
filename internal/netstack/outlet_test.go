// SPDX-License-Identifier: AGPL-3.0-or-later

package netstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// testDevice stands in for a tunnel device that says it takes packets of TCP of up
// to 5000 bytes, on an MTU of 1400. What is over the MTU goes to large, or to
// the host behind it if that is nil.
type testDevice struct {
	host  *Stack
	large func(p []byte) error

	mu    sync.Mutex
	sizes map[uint8][]int // of the packets it was given, by protocol
}

const largestPacket = 5000

func (d *testDevice) LargestPacket() int { return largestPacket }

func (d *testDevice) WritePacket(p []byte) error {
	protocol := p[9]
	if p[0]>>4 == 6 {
		protocol = p[6]
	}
	d.mu.Lock()
	if d.sizes == nil {
		d.sizes = map[uint8][]int{}
	}
	d.sizes[protocol] = append(d.sizes[protocol], len(p))
	d.mu.Unlock()
	if len(p) > gatewayMTU && d.large != nil {
		return d.large(p)
	}
	d.host.WritePacket(p)
	return nil
}

// over returns how many packets of protocol it was given over the MTU, and the
// size of the largest.
func (d *testDevice) over(protocol uint8) (n, largest int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, size := range d.sizes[protocol] {
		if size > gatewayMTU {
			n++
		}
		largest = max(largest, size)
	}
	return n, largest
}

const (
	tcpProtocol = uint8(header.TCPProtocolNumber)
	udpProtocol = uint8(header.UDPProtocolNumber)
	fragment    = 44 // IPv6's header of a fragment
)

// echoed sends size bytes to dst, whose handler sends them back, and checks what
// came.
func echoed(t *testing.T, host *Stack, dst string, size int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := host.DialContext(ctx, "tcp", dst)
	if err != nil {
		t.Fatalf("%s: %v", dst, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	sent := make([]byte, size)
	rand.Read(sent)
	go func() {
		conn.Write(sent)
		conn.(interface{ CloseWrite() error }).CloseWrite()
	}()
	if got, err := io.ReadAll(conn); err != nil || !bytes.Equal(got, sent) {
		t.Fatalf("%s: %d bytes came back as %d: %v", dst, len(sent), len(got), err)
	}
}

var both = []string{"198.51.100.7:443", "[2001:db8::7]:443"}

// To a device that takes them, TCP goes in packets larger than the MTU. A
// datagram never does, however large it is: it goes in fragments, as before.
func TestLargePackets(t *testing.T) {
	var dev *testDevice
	host, _ := behind(t, &recorder{}, func(host *Stack) Outlet {
		dev = &testDevice{host: host}
		return dev
	})
	for _, dst := range both {
		echoed(t, host, dst, 2<<20)
	}
	if n, largest := dev.over(tcpProtocol); n < 100 || largest > largestPacket {
		t.Errorf("%d packets over the MTU, the largest of %d bytes", n, largest)
	}

	for _, dst := range both {
		conn, err := host.DialContext(context.Background(), "udp", dst)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		sent := bytes.Repeat([]byte("datagram"), 240) // of 1920 bytes
		if _, err := conn.Write(sent); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 5000)
		if n, err := conn.Read(got); err != nil || string(got[:n]) != "re:"+string(sent) {
			t.Fatalf("%s: a datagram of %d bytes came back as %d: %v", dst, len(sent), n, err)
		}
	}
	for _, protocol := range []uint8{udpProtocol, fragment} {
		if n, largest := dev.over(protocol); n > 0 || largest == 0 {
			t.Errorf("protocol %d: %d packets over the MTU, the largest of %d bytes", protocol, n, largest)
		}
	}
}

// Whatever a device that said it takes large packets does with them, what is
// sent arrives whole: where it refuses them, or loses them without a word.
func TestLargePacketsGoWrong(t *testing.T) {
	for name, large := range map[string]func([]byte) error{
		"refused": func([]byte) error { return os.NewSyscallError("write", syscall.ENOBUFS) },
		"lost":    func([]byte) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			var dev *testDevice
			host, _ := behind(t, &recorder{}, func(host *Stack) Outlet {
				dev = &testDevice{host: host, large: large}
				return dev
			})
			start := time.Now()
			for _, dst := range both {
				echoed(t, host, dst, 1<<20)
			}
			// One was tried, and the next is only after a while.
			if n, _ := dev.over(tcpProtocol); n != 1 {
				t.Errorf("%d large packets were tried", n)
			}
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("it took %v", took)
			}
		})
	}

	// Now and then one is refused: not even then is anything lost.
	t.Run("at times", func(t *testing.T) {
		var dev *testDevice
		n := 0
		host, gateway := behind(t, &recorder{}, func(host *Stack) Outlet {
			dev = &testDevice{host: host}
			dev.large = func(p []byte) error {
				if n++; n%7 == 0 {
					return os.NewSyscallError("write", syscall.ENOBUFS)
				}
				host.WritePacket(p)
				return nil
			}
			return dev
		})
		stop := make(chan struct{})
		defer close(stop)
		go func() { // the rest after each, over at once
			for {
				select {
				case <-stop:
					return
				case <-time.After(time.Millisecond):
					l := &gateway.link.large
					l.mu.Lock()
					l.rest = time.Time{}
					l.mu.Unlock()
				}
			}
		}()
		echoed(t, host, both[0], 4<<20)
		if n, _ := dev.over(tcpProtocol); n < 14 {
			t.Errorf("only %d large packets were tried", n)
		}
	})
}

// packetOf makes a packet of TCP with 12 bytes of options, from 10.9.0.2 port 5000
// to 198.51.100.7 port 443, or over IPv6 from fd00:9::2 to 2001:db8::7.
func packetOf(v6 bool, seq uint32, flags header.TCPFlags, data []byte) []byte {
	var p []byte
	at := header.IPv4MinimumSize
	src, dst := tcpip.AddrFromSlice([]byte{10, 9, 0, 2}), tcpip.AddrFromSlice([]byte{198, 51, 100, 7})
	size := header.TCPMinimumSize + 12 + len(data)
	if v6 {
		at = header.IPv6MinimumSize
		a, b := netip.MustParseAddr("fd00:9::2").As16(), netip.MustParseAddr("2001:db8::7").As16()
		src, dst = tcpip.AddrFrom16(a), tcpip.AddrFrom16(b)
		p = make([]byte, at+size)
		header.IPv6(p).Encode(&header.IPv6Fields{PayloadLength: uint16(size), TransportProtocol: header.TCPProtocolNumber, HopLimit: 64, SrcAddr: src, DstAddr: dst})
	} else {
		p = make([]byte, at+size)
		header.IPv4(p).Encode(&header.IPv4Fields{TotalLength: uint16(at + size), ID: uint16(seq), Flags: header.IPv4FlagDontFragment, TTL: 64, Protocol: tcpProtocol, SrcAddr: src, DstAddr: dst})
		header.IPv4(p).SetChecksum(^header.IPv4(p).CalculateChecksum())
	}
	tcp := header.TCP(p[at:])
	tcp.Encode(&header.TCPFields{SrcPort: 5000, DstPort: 443, SeqNum: seq, AckNum: 77, DataOffset: header.TCPMinimumSize + 12, Flags: flags, WindowSize: 500})
	copy(tcp[header.TCPMinimumSize:], []byte{1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 8}) // timestamps
	copy(tcp[header.TCPMinimumSize+12:], data)
	tcp.SetChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(size)))
	finishChecksum(p, at)
	return p
}

// valid checks the lengths and the checksums of a packet of TCP, as the host it is
// for does, and returns where TCP begins in it.
func valid(t *testing.T, p []byte) int {
	t.Helper()
	at := header.IPv4MinimumSize
	var src, dst tcpip.Address
	if p[0]>>4 == 4 {
		ip := header.IPv4(p)
		if !ip.IsValid(len(p)) || int(ip.TotalLength()) != len(p) || !ip.IsChecksumValid() {
			t.Errorf("the IPv4 header of a packet of %d bytes: %x", len(p), p[:20])
		}
		src, dst = ip.SourceAddress(), ip.DestinationAddress()
	} else {
		at = header.IPv6MinimumSize
		ip := header.IPv6(p)
		if !ip.IsValid(len(p)) || int(ip.PayloadLength()) != len(p)-at {
			t.Errorf("the IPv6 header of a packet of %d bytes: %x", len(p), p[:40])
		}
		src, dst = ip.SourceAddress(), ip.DestinationAddress()
	}
	tcp := header.TCP(p[at:])
	data := tcp.Payload()
	if !tcp.IsChecksumValid(src, dst, checksum.Checksum(data, 0), uint16(len(data))) {
		t.Errorf("the checksum of a packet of %d bytes: %x", len(p), p[at:at+20])
	}
	return at
}

// A packet of several segments that is cut up says in pieces what it said whole.
func TestWriteCut(t *testing.T) {
	flags := header.TCPFlagAck | header.TCPFlagPsh | header.TCPFlagFin
	for _, v6 := range []bool{false, true} {
		mss := gatewayMTU - header.IPv4MinimumSize - header.TCPMinimumSize - 12
		if v6 {
			mss -= header.IPv6MinimumSize - header.IPv4MinimumSize
		}
		for _, size := range []int{1, mss, mss + 1, 5 * mss, 5*mss + 700} {
			var pieces [][]byte
			l := newOutletLink(gatewayMTU, outlet(func(p []byte) error {
				pieces = append(pieces, bytes.Clone(p))
				return nil
			}), slog.New(slog.DiscardHandler))
			data := make([]byte, size)
			rand.Read(data)
			const seq = 1<<32 - 2000 // it goes past zero on the way
			whole := packetOf(v6, seq, flags, data)
			if err := l.writeCut(bytes.Clone(whole), valid(t, whole), mss); err != nil {
				t.Fatal(err)
			}
			var got []byte
			ids := map[uint16]bool{}
			for i, p := range pieces {
				at := valid(t, p)
				tcp := header.TCP(p[at:])
				if len(p) > gatewayMTU || tcp.SequenceNumber() != seq+uint32(len(got)) {
					t.Errorf("piece %d of %d: %d bytes from %d on, after %d", i, len(pieces), len(p), tcp.SequenceNumber()-seq, len(got))
				}
				want := flags
				if i < len(pieces)-1 {
					want = header.TCPFlagAck
				}
				if tcp.Flags() != want || tcp.AckNumber() != 77 || tcp.WindowSize() != 500 || !bytes.Equal(tcp.Options(), header.TCP(whole[at:]).Options()) {
					t.Errorf("piece %d of %d: %v, %d, %d, %x", i, len(pieces), tcp.Flags(), tcp.AckNumber(), tcp.WindowSize(), tcp.Options())
				}
				if !v6 {
					ids[header.IPv4(p).ID()] = true
				}
				got = append(got, tcp.Payload()...)
			}
			if !bytes.Equal(got, data) || len(pieces) != (size+mss-1)/mss || !v6 && len(ids) != len(pieces) {
				t.Errorf("%d bytes (IPv6: %v) went in %d pieces with %d identifications, and came to %d", size, v6, len(pieces), len(ids), len(got))
			}
		}
	}
}

// Large packets are trusted once one was acknowledged, and until then one is out
// at a time.
func TestLargePacketsAreTriedFirst(t *testing.T) {
	first := packetOf(false, 1000, header.TCPFlagAck, make([]byte, 4000))
	other := packetOf(true, 1000, header.TCPFlagAck, make([]byte, 4000))
	// answer is what the application's side says to p's: that it has all
	// before seq.
	answer := func(p []byte, at int, seq uint32) []byte {
		a := bytes.Clone(p[:at+header.TCPMinimumSize])
		copy(a[12:16], p[16:20])
		copy(a[16:20], p[12:16])
		tcp := header.TCP(a[at:])
		tcp.SetSourcePort(header.TCP(p[at:]).DestinationPort())
		tcp.SetDestinationPort(header.TCP(p[at:]).SourcePort())
		tcp.SetAckNumber(seq)
		return a
	}
	made := func() *largePackets {
		return &largePackets{limit: largestPacket, log: slog.New(slog.DiscardHandler)}
	}
	over := func(l *largePackets) { // the time to rest, or to wait
		l.mu.Lock()
		l.rest, l.sent = time.Time{}, time.Time{}
		l.mu.Unlock()
	}

	l := made()
	if l.may(packetOf(false, 1, header.TCPFlagAck, make([]byte, largestPacket)), 20) {
		t.Error("a packet larger than the outlet takes")
	}
	if !l.may(first, 20) || l.may(first, 20) || l.may(other, 40) {
		t.Error("before the first was acknowledged there is one, and no other")
	}
	l.heard(answer(first, 20, 4999), 20)                         // all but the last byte
	l.heard(answer(other, 40, 5000), 40)                         // of another connection
	l.heard(first[:20+header.TCPMinimumSize-1], 20)              // cut short
	l.sending(packetOf(false, 5000, header.TCPFlagAck, nil), 20) // what comes after it
	if l.may(other, 40) {
		t.Error("another went before the first was acknowledged")
	}
	l.heard(answer(first, 20, 5000), 20)
	if !l.may(first, 20) || !l.may(other, 40) {
		t.Error("not all went after the first was acknowledged")
	}
	l.refused(syscall.ENOBUFS)
	if l.may(other, 40) {
		t.Error("one went right after another was refused")
	}
	if over(l); !l.may(other, 40) || l.may(first, 20) {
		t.Error("a while after one was refused, there is one again, and no other")
	}

	// One that has to be sent again was lost, whoever acknowledges it then.
	l = made()
	for i := range trials {
		if !l.may(first, 20) {
			t.Fatalf("try %d", i)
		}
		if i%2 == 0 {
			l.sending(packetOf(false, 1000, header.TCPFlagAck, make([]byte, 100)), 20)
		} else {
			over(l)
			l.may(other, 40) // looks at the time
		}
		l.heard(answer(first, 20, 5000), 20)
		if l.may(first, 20) {
			t.Fatalf("one went right after try %d was lost", i)
		}
		over(l)
	}
	if l.may(first, 20) || !l.over.Load() {
		t.Error("they went on after all of them were lost")
	}

	// The kernel says of one that it cannot be handed on.
	for _, icmp := range [][]byte{
		append(append([]byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0}, make([]byte, 8)...), 3, 4, 0, 0, 0, 0, 5, 0xdc),
		append(append([]byte{0x60, 0, 0, 0, 0, 8, 58, 64}, make([]byte, 32)...), 2, 0, 0, 0, 0, 0, 5, 0xdc),
	} {
		l = made()
		for _, p := range [][]byte{icmp[:20], append(bytes.Clone(icmp[:len(icmp)-8]), 0, 0, 0, 0, 0, 0, 0, 0), first} {
			if l.tooBig(p); l.over.Load() {
				t.Errorf("%x was taken for a packet that was too big", p[:20])
			}
		}
		if l.tooBig(icmp); !l.over.Load() || l.may(first, 20) {
			t.Error("large packets go on after one was too big to be handed on")
		}
	}

	none := &largePackets{log: slog.New(slog.DiscardHandler)}
	if none.may(first, 20) {
		t.Error("a large packet for an outlet that takes none")
	}
}

// Packets are one run while they are one connection's data in order, and alike.
func TestRun(t *testing.T) {
	const ack, psh, fin = header.TCPFlagAck, header.TCPFlagPsh, header.TCPFlagFin
	data := func(n int) []byte { return bytes.Repeat([]byte{7}, n) }
	for _, v6 := range []bool{false, true} {
		at := header.IPv4MinimumSize
		if v6 {
			at = header.IPv6MinimumSize
		}
		// changed is the packet that would go on a run of one of 100 bytes from
		// 1000 on, but for one byte.
		changed := func(i int, b byte) []byte {
			p := packetOf(v6, 1100, ack, data(100))
			p[i] ^= b
			return p
		}
		type packets = [][]byte
		tests := map[string]struct {
			packets packets
			want    int
		}{
			"one":                  {packets{packetOf(v6, 1000, ack, data(100))}, 1},
			"two":                  {packets{packetOf(v6, 1000, ack, data(100)), packetOf(v6, 1100, ack, data(100))}, 2},
			"of any size, pushed":  {packets{packetOf(v6, 1000, ack|psh, data(100)), packetOf(v6, 1100, ack|psh, data(1)), packetOf(v6, 1101, ack, data(300))}, 3},
			"past zero":            {packets{packetOf(v6, 1<<32-50, ack, data(100)), packetOf(v6, 50, ack, data(100))}, 2},
			"to the end":           {packets{packetOf(v6, 1000, ack, data(100)), packetOf(v6, 1100, ack|fin, data(100)), packetOf(v6, 1200, ack, data(100))}, 2},
			"one missing":          {packets{packetOf(v6, 1000, ack, data(100)), packetOf(v6, 1200, ack, data(100))}, 1},
			"the same again":       {packets{packetOf(v6, 1000, ack, data(100)), packetOf(v6, 1000, ack, data(100))}, 1},
			"no data first":        {packets{packetOf(v6, 1000, ack, nil), packetOf(v6, 1000, ack, data(100))}, 1},
			"no data after":        {packets{packetOf(v6, 1000, ack, data(100)), packetOf(v6, 1100, ack, nil)}, 1},
			"a reset":              {packets{packetOf(v6, 1000, ack, data(100)), packetOf(v6, 1100, ack|header.TCPFlagRst, data(100))}, 1},
			"a first one":          {packets{packetOf(v6, 1000, header.TCPFlagSyn, data(100)), packetOf(v6, 1100, ack, data(100))}, 1},
			"urgent":               {packets{packetOf(v6, 1000, ack, data(100)), packetOf(v6, 1100, ack|header.TCPFlagUrg, data(100))}, 1},
			"another way":          {packets{packetOf(v6, 1000, ack, data(100)), packetOf(!v6, 1100, ack, data(100))}, 1},
			"another address":      {packets{packetOf(v6, 1000, ack, data(100)), changed(at-1, 1)}, 1},
			"another source":       {packets{packetOf(v6, 1000, ack, data(100)), changed(at-5, 1)}, 1},
			"another port":         {packets{packetOf(v6, 1000, ack, data(100)), changed(at+1, 1)}, 1},
			"another window":       {packets{packetOf(v6, 1000, ack, data(100)), changed(at+15, 1)}, 1},
			"more acknowledged":    {packets{packetOf(v6, 1000, ack, data(100)), changed(at+11, 1)}, 1},
			"another time":         {packets{packetOf(v6, 1000, ack, data(100)), changed(at+27, 1)}, 1},
			"another class":        {packets{packetOf(v6, 1000, ack, data(100)), changed(1, 0x20)}, 1},
			"another checksum":     {packets{packetOf(v6, 1000, ack, data(100)), changed(at+17, 1)}, 2},
			"shorter than it says": {packets{packetOf(v6, 1000, ack, data(100)), packetOf(v6, 1100, ack, data(100))[:at+60]}, 1},
			"nothing":              {packets{nil, packetOf(v6, 1000, ack, data(100))}, 1},
			"a byte":               {packets{{0x45}, {0x60}, {0}}, 1},
		}
		if !v6 {
			tests["a fragment"] = struct {
				packets packets
				want    int
			}{packets{packetOf(v6, 1000, ack, data(100)), changed(6, 0x20)}, 1}
			tests["with options of IP"] = struct {
				packets packets
				want    int
			}{packets{packetOf(v6, 1000, ack, data(100)), changed(0, 3)}, 1}
		}
		var many packets
		for i := range 50 {
			many = append(many, packetOf(v6, uint32(1400*i), ack, data(1400)))
		}
		tests["more than one holds"] = struct {
			packets packets
			want    int
		}{many, 46}
		for name, test := range tests {
			if n, size := run(test.packets); n != test.want || n == 1 && size != len(test.packets[0]) || size > maxPacket {
				t.Errorf("%s (IPv6: %v): a run of %d, %d bytes; want %d", name, v6, n, size, test.want)
			}
		}
	}
}

// What an application sends, handed over many packets at a time, arrives as it
// was sent, and so does where it ended.
func TestWritePackets(t *testing.T) {
	host, err := New([]netip.Addr{netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("fd00:9::2")}, nil, gatewayMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	gateway, err := NewGateway(gatewayMTU, outlet(func(p []byte) error { host.WritePacket(p); return nil }), &recorder{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	packets, merged := make(chan []byte, 1000), 0
	go func() {
		defer close(packets)
		for buf := make([]byte, gatewayMTU); ; {
			n, err := host.ReadPacket(buf)
			if err != nil {
				return
			}
			packets <- bytes.Clone(buf[:n])
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for p := range packets {
			waiting := [][]byte{p}
			for len(packets) > 0 && len(waiting) < 32 {
				if p, ok := <-packets; ok {
					waiting = append(waiting, p)
				}
			}
			if n, _ := run(waiting); n > 1 {
				merged++
			}
			gateway.WritePackets(waiting)
		}
	}()
	for _, dst := range both {
		echoed(t, host, dst, 4<<20)
	}
	host.Close()
	<-done
	if merged < 50 {
		t.Errorf("only %d runs were merged", merged)
	}
}

// No packet, whatever is in it, does more than be dropped.
func FuzzWritePackets(f *testing.F) {
	f.Add(slices.Concat(packetOf(false, 1, header.TCPFlagAck, []byte("abc")), packetOf(false, 4, header.TCPFlagAck, []byte("def"))), uint16(55))
	f.Add(slices.Concat(packetOf(true, 1, header.TCPFlagAck, []byte("abc")), packetOf(true, 4, header.TCPFlagAck, []byte("def"))), uint16(75))
	f.Add([]byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 4, 0, 0, 0, 0, 0, 0}, uint16(28))
	gateway, err := NewGateway(gatewayMTU, &testDevice{large: func([]byte) error { return nil }, host: &Stack{}}, &recorder{}, nil)
	if err != nil {
		f.Fatal(err)
	}
	gateway.link.out = outlet(func([]byte) error { return nil })
	f.Cleanup(func() { gateway.Close() })
	f.Fuzz(func(t *testing.T, all []byte, size uint16) {
		var packets [][]byte
		for each := max(int(size), 1); len(all) > 0; {
			n := min(each, len(all))
			packets, all = append(packets, all[:n]), all[n:]
		}
		gateway.link.large.waiting.Store(true)
		for rest := packets; len(rest) > 0; {
			n, size := run(rest)
			if n < 1 || n > len(rest) || size > maxPacket && n > 1 {
				t.Fatalf("a run of %d of %d packets, %d bytes", n, len(rest), size)
			}
			rest = rest[n:]
		}
		gateway.WritePackets(packets)
	})
}

// A connection that writes itself out, and a flow read datagram by datagram, end
// as their readers would see them end.
func TestReadersEnd(t *testing.T) {
	type ended struct {
		what string
		n    int64
		err  error
	}
	ends := make(chan ended, 8)
	host, _ := behind(t, &reading{
		stream: func(conn net.Conn) {
			n, err := io.Copy(io.Discard, conn)
			ends <- ended{"stream", n, err}
		},
		datagrams: func(conn *Datagrams) {
			var n int64
			used := time.Now()
			buffers := &sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}
			err := conn.ReadEach(200*time.Millisecond, func() time.Time { return used }, buffers, func(p []byte) error {
				used = time.Now()
				if string(p) == "stop" {
					return io.ErrUnexpectedEOF
				}
				n += int64(len(p))
				return nil
			})
			ends <- ended{"datagrams", n, err}
		},
	}, func(host *Stack) Outlet { return outlet(func(p []byte) error { host.WritePacket(p); return nil }) })
	next := func() ended {
		select {
		case e := <-ends:
			return e
		case <-time.After(10 * time.Second):
			t.Fatal("it did not end")
			return ended{}
		}
	}
	dial := func(network string) net.Conn {
		conn, err := host.DialContext(context.Background(), network, both[0])
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}

	conn := dial("tcp")
	conn.Write(make([]byte, 100000))
	conn.Close()
	if e := next(); e.n != 100000 || e.err != nil {
		t.Errorf("a connection that was closed: %+v", e)
	}

	conn = dial("udp")
	for range 5 { // longer than it may be quiet, but it is not
		conn.Write(make([]byte, 3000))
		time.Sleep(100 * time.Millisecond)
	}
	if e := next(); e.n != 15000 || !errors.Is(e.err, errQuiet) {
		t.Errorf("a flow that went quiet: %+v", e)
	}
	conn = dial("udp")
	conn.Write([]byte("go on"))
	conn.Write([]byte("stop"))
	if e := next(); e.n != 5 || !errors.Is(e.err, io.ErrUnexpectedEOF) {
		t.Errorf("a flow whose reader stopped: %+v", e)
	}
}

// reading is a handler that takes everything, and has it read as it says.
type reading struct {
	stream    func(net.Conn)
	datagrams func(*Datagrams)
}

func (r *reading) Refuses(Flow) bool { return false }

func (r *reading) Stream(_ Flow, accept func() (net.Conn, error), _ func()) {
	if conn, err := accept(); err == nil {
		defer conn.Close()
		r.stream(conn)
	}
}

func (r *reading) Datagrams(_ Flow, conn *Datagrams) {
	defer conn.Close()
	r.datagrams(conn)
}
