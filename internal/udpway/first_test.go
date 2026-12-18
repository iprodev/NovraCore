// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestFirstPacketsLookTheirKind(t *testing.T) {
	stun := FirstPackets(FirstSTUN)
	if len(stun) != 1 || len(stun[0]) != 28 {
		t.Fatalf("STUN: %x", stun)
	}
	s := stun[0]
	if binary.BigEndian.Uint16(s) != 1 || binary.BigEndian.Uint16(s[2:]) != 8 || binary.BigEndian.Uint32(s[4:]) != 0x2112A442 ||
		binary.BigEndian.Uint16(s[20:]) != 0x8028 || binary.BigEndian.Uint32(s[24:]) != crc32.ChecksumIEEE(s[:20])^0x5354554e {
		t.Errorf("not a Binding Request with its FINGERPRINT: %x", s)
	}
	if again := FirstPackets(FirstSTUN)[0]; bytes.Equal(again[8:20], s[8:20]) {
		t.Error("the same transaction twice")
	}
	dns := FirstPackets(FirstDNS)
	if len(dns) != 1 {
		t.Fatal("DNS: none")
	}
	d := dns[0]
	if binary.BigEndian.Uint16(d[2:]) != 0x0120 || binary.BigEndian.Uint16(d[4:]) != 1 || binary.BigEndian.Uint16(d[10:]) != 1 {
		t.Errorf("not a query: %x", d)
	}
	// The name, its type and class, then the OPT record.
	i := 12
	var labels []string
	for d[i] != 0 {
		labels = append(labels, string(d[i+1:i+1+int(d[i])]))
		i += 1 + int(d[i])
	}
	i++
	if len(labels) < 2 || binary.BigEndian.Uint16(d[i:]) != 1 || binary.BigEndian.Uint16(d[i+2:]) != 1 || d[i+4] != 0 || binary.BigEndian.Uint16(d[i+5:]) != 41 || len(d) != i+15 {
		t.Errorf("the question: %v %x", labels, d[i:])
	}
	if FirstPackets("") != nil || FirstPackets("quic") != nil || !ValidFirst("") || ValidFirst("quic") {
		t.Error("something first for nothing")
	}
}

// read collects what a socket gets for a while.
func read(t *testing.T, c *net.UDPConn) [][]byte {
	t.Helper()
	var got [][]byte
	buf := make([]byte, 2048)
	for {
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := c.Read(buf)
		if err != nil {
			return got
		}
		got = append(got, append([]byte(nil), buf[:n]...))
	}
}

func TestGreetingOncePerPort(t *testing.T) {
	srv, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer srv.Close()
	pc, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	g := Greeting(pc, FirstSTUN)
	defer g.Close()
	for _, m := range []string{"one", "two"} {
		g.WriteTo([]byte(m), srv.LocalAddr())
	}
	got := read(t, srv)
	if len(got) != 3 || binary.BigEndian.Uint32(got[0][4:]) != 0x2112A442 || string(got[1]) != "one" || string(got[2]) != "two" {
		t.Errorf("got %q", got)
	}
	if Greeting(pc, "") != net.PacketConn(pc) {
		t.Error("a socket greeting with nothing was wrapped")
	}

	// A hopper greets each port it moves to.
	a, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer a.Close()
	conn, _ := net.ListenUDP("udp4", nil)
	h, _ := NewHopper(conn, netip.MustParseAddr("127.0.0.1"), []uint16{uint16(a.LocalAddr().(*net.UDPAddr).Port)}, 0)
	h.Greet(FirstDNS)
	defer h.Close()
	h.WriteTo([]byte("q1"), nil)
	h.WriteTo([]byte("q2"), nil)
	got = read(t, a)
	if len(got) != 3 || binary.BigEndian.Uint16(got[0][2:]) != 0x0120 || string(got[1]) != "q1" {
		t.Errorf("the hopper sent %q", got)
	}
}
