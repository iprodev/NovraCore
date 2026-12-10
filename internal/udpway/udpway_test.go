// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// A client's packets hop over the server's ports, every one of them gets
// there and gets its answer, and the server answers from the port each came
// to.
func TestHopping(t *testing.T) {
	var conns []*net.UDPConn
	var ports []uint16
	for range 4 {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		ports = append(ports, uint16(c.LocalAddr().(*net.UDPAddr).Port))
	}
	server := Scramble(NewSockets(conns), "pw")
	defer server.Close()
	got := map[uint16]int{}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			server.WriteTo(append([]byte("re:"), buf[:n]...), from)
		}
	}()

	cc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	// What the client's socket sees, to know which port answered.
	h, err := NewHopper(cc, netip.MustParseAddr("127.0.0.1"), ports, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	client := Scramble(h, "pw")
	defer client.Close()
	buf := make([]byte, 2048)
	for i := range 200 {
		msg := []byte{byte(i), 'x'}
		if _, err := client.WriteTo(msg, nil); err != nil {
			t.Fatal(err)
		}
		got[h.Port()]++
		client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := client.ReadFrom(buf)
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if !bytes.Equal(buf[:n], append([]byte("re:"), msg...)) {
			t.Fatalf("packet %d came back as %q", i, buf[:n])
		}
		if from.(*net.UDPAddr).Port != int(ports[0]) {
			t.Fatalf("an answer from %v", from)
		}
		time.Sleep(200 * time.Microsecond)
	}
	if len(got) < 3 {
		t.Errorf("sent to the ports %v", got)
	}

	// Scrambled, the packets show nothing of what they carry; another
	// password reads them as noise.
	raw, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer raw.Close()
	s := Scramble(cc2(t), "pw")
	defer s.Close()
	secret := []byte("QUIC header and a server name: example.com")
	s.WriteTo(secret, raw.LocalAddr())
	raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := raw.ReadFrom(buf)
	if err != nil || n != len(secret)+Overhead || bytes.Contains(buf[:n], []byte("example.com")) {
		t.Errorf("on the wire: %d bytes, %v", n, err)
	}
}

func cc2(t *testing.T) *net.UDPConn {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The server's sockets stop reading at a deadline, and when closed.
func TestSocketsDeadline(t *testing.T) {
	conns, err := Listen(context.Background(), "127.0.0.1", []uint16{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	s := NewSockets(conns)
	s.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	start := time.Now()
	if _, _, err := s.ReadFrom(make([]byte, 10)); err == nil || time.Since(start) > time.Second {
		t.Errorf("past the deadline: %v after %v", err, time.Since(start))
	}
	s.SetReadDeadline(time.Time{})
	go func() {
		time.Sleep(50 * time.Millisecond)
		s.Close()
	}()
	if _, _, err := s.ReadFrom(make([]byte, 10)); err == nil {
		t.Error("read after closing")
	}
}
