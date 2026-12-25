// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"encoding/binary"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/stunmsg"
)

func TestFirstPacketsLookTheirKind(t *testing.T) {
	stun := FirstPackets(FirstSTUN)
	if len(stun) != 2 {
		t.Fatalf("STUN: %x", stun)
	}
	for _, b := range stun {
		if m, ok := stunmsg.Parse(b); !ok || len(b) != 96 || m.Kind != stunmsg.BindingRequest || !m.FingerprintOK() {
			t.Errorf("not a binding request of a call's: %x", b)
		}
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

// What goes first goes once, ahead of the first packet, and again ahead of the
// next after a silence, by the clock on the wall.
func TestGreeting(t *testing.T) {
	for kind, begins := range map[string][]string{FirstSTUN: {"stun", "stun"}, FirstDNS: {"dns"}} {
		t.Run(kind, func(t *testing.T) { testGreeting(t, kind, begins) })
	}
	pc, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer pc.Close()
	if Greeting(pc, "") != net.PacketConn(pc) {
		t.Error("a socket with nothing to go first was wrapped")
	}
}

func testGreeting(t *testing.T, kind string, begins []string) {
	srv, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer srv.Close()
	pc, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	g := Greeting(pc, kind)
	defer g.Close()
	send := func(m string) { g.WriteTo([]byte(m), srv.LocalAddr()) }
	quiet := func(d time.Duration) { g.(*greeting).sent -= int64(d) }
	send("one")
	send("two")
	quiet(firstAgain - time.Second)
	send("three")
	quiet(firstAgain)
	send("four")
	send("five")
	var got []string
	for _, b := range read(t, srv) {
		switch {
		case stunmsg.Is(b):
			got = append(got, "stun")
		case len(b) > 12 && b[2] == 1 && b[5] == 1: // a query, of one question
			got = append(got, "dns")
		default:
			got = append(got, string(b))
		}
	}
	if want := slices.Concat(begins, []string{"one", "two", "three"}, begins, []string{"four", "five"}); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
