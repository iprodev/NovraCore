// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"math/bits"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"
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

	h, err := NewHopper(HopperConfig{Addr: netip.MustParseAddr("127.0.0.1"), Ports: ports, Every: time.Millisecond,
		Open: func() (*net.UDPConn, error) { return net.ListenUDP("udp4", nil) }})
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

// unlikely is how far bytes are from each being as likely as another: 255, more or less, for
// what is random, and over 400 not once in millions.
func unlikely(by *[256]int) (chi float64) {
	all := 0
	for _, k := range by {
		all += k
	}
	expect := float64(all) / 256
	for _, k := range by {
		chi += (float64(k) - expect) * (float64(k) - expect) / expect
	}
	return chi
}

// seen is a packet connection that keeps what is written to it.
type seen struct {
	net.PacketConn
	packets [][]byte
}

func (s *seen) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.packets = append(s.packets, bytes.Clone(p))
	return len(p), nil
}

func (s *seen) TakesSegments() bool { return true }

func (s *seen) WriteSegments(b []byte, size int, _ net.Addr) error {
	for p := range slices.Chunk(b, size) {
		s.packets = append(s.packets, bytes.Clone(p))
	}
	return nil
}

func (s *seen) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(s.packets) == 0 {
		return 0, nil, io.EOF
	}
	n := copy(p, s.packets[0])
	s.packets = s.packets[1:]
	return n, nil, nil
}

// Of a packet with a long header all is hidden, of any other the head, which is all that QUIC
// shows of it: either way, one by one or many at once, each byte of what goes is as likely as
// another in every place, and it is read as it was.
func TestWhatIsHiddenOfAPacket(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(1, 2))
	short := func(size int) []byte {
		// A flags byte, a connection's name and a number that are the same in every
		// packet; and what is sealed.
		p := make([]byte, size)
		copy(p, "\x41the same name each time\x00\x00\x00\x07")
		for i := 28; i < size; i++ {
			p[i] = byte(rng.Uint32())
		}
		return p
	}
	long := func(size int) []byte {
		p := bytes.Repeat([]byte("nothing of it is sealed. "), size/25+1)[:size]
		p[0] = 0xc3
		return p
	}
	for _, c := range []struct {
		name   string
		packet func(int) []byte
		clear  int // from where on it goes as it is
	}{{"a short header", short, headMost}, {"a long header", long, 1200}} {
		t.Run(c.name, func(t *testing.T) {
			wire := &seen{}
			from, to := Scramble(wire, "pw"), Scramble(wire, "pw")
			var at [1200 + nonceSize][256]int
			buf := make([]byte, 1500)
			set, all := 0, 0
			for range 2500 {
				// Five one by one, the last of them shorter, and five at once.
				var said [][]byte
				for i := range 10 {
					size := 1200
					if i%5 == 4 {
						size = 1 + rng.IntN(1200)
					}
					said = append(said, c.packet(size))
				}
				for _, p := range said[:5] {
					if n, err := from.WriteTo(p, nil); n != len(p) || err != nil {
						t.Fatal(n, err)
					}
				}
				if err := from.(Segments).WriteSegments(bytes.Join(said[5:], nil), 1200, nil); err != nil {
					t.Fatal(err)
				}
				if len(wire.packets) != len(said) {
					t.Fatalf("%d packets went, of %d", len(wire.packets), len(said))
				}
				for i, w := range wire.packets {
					if len(w) != len(said[i])+Overhead {
						t.Fatalf("one of %d bytes went as %d", len(said[i]), len(w))
					}
					for j, b := range w {
						at[j][b]++
						set, all = set+bits.OnesCount8(b), all+1
					}
					if n := len(said[i]); n > c.clear && !bytes.Equal(w[nonceSize+c.clear:], said[i][c.clear:]) {
						t.Fatal("what QUIC sealed was changed")
					}
				}
				for _, p := range said {
					if n, _, err := to.ReadFrom(buf); err != nil || !bytes.Equal(buf[:n], p) {
						t.Fatalf("one of %d bytes was read as %d, %v", len(p), n, err)
					}
				}
			}
			for i := range at {
				if chi := unlikely(&at[i]); chi > 400 {
					t.Errorf("byte %d is not as likely to be one as another: %.0f", i, chi)
				}
			}
			if each := float64(set) / float64(all); each < 3.995 || each > 4.005 {
				t.Errorf("%.4f bits are set in a byte", each)
			}
		})
	}
}

// One of before, when all of every packet was XORed, reads nothing, and is read as nothing:
// not a connection that is made and carries nothing.
func TestOneOfBeforeIsAStranger(t *testing.T) {
	wire := &seen{}
	before := &scrambled{PacketConn: wire, key: sha256.Sum256([]byte("novra/udpway pw"))}
	first := append([]byte{0xc3, 0, 0, 0, 1}, make([]byte, 1195)...)
	for from, to := range map[net.PacketConn]net.PacketConn{before: Scramble(wire, "pw"), Scramble(wire, "pw"): before} {
		from.WriteTo(first, nil)
		p := make([]byte, 1500)
		if n, _, err := to.ReadFrom(p); err != nil || bytes.Equal(p[:5], first[:5]) || bytes.Equal(p[:n], first) {
			t.Errorf("%d bytes are read as they were, %v", n, err)
		}
	}
}

// All of what a QUIC connection sends is random on the wire, in every place of its packets,
// on both sides; and a server's packets go many at once, each whole, from the port its client
// sends to.
func TestAConnectionIsRandomOnTheWire(t *testing.T) {
	conns, err := Listen(context.Background(), "127.0.0.1", []uint16{0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	socks := NewSockets(conns)
	defer socks.Close()
	down, up := &watched{Sockets: socks}, &watched{}
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	cert := selfsigned(t)
	const each = 12 << 20
	server := &quic.Transport{Conn: Scramble(down, "pw")}
	ln, err := server.Listen(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"x"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		st, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		had := make(chan struct{})
		go func() {
			defer close(had)
			io.Copy(io.Discard, st)
		}()
		st.Write(make([]byte, each))
		<-had // all that the client sends too, before it is told that this is all
		st.Close()
	}()
	dial := &quic.Transport{Conn: Scramble(&counted{client, up}, "pw")}
	conn, err := dial.Dial(ctx, conns[1].LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		st.Write(make([]byte, each))
		st.Close()
	}()
	if n, err := io.Copy(io.Discard, st); n != each || err != nil {
		t.Fatalf("%d bytes came, %v", n, err)
	}
	for name, w := range map[string]*watched{"the server": down, "the client": up} {
		w.mu.Lock()
		t.Logf("%s: %d packets, %d of them with others", name, w.packets, w.together)
		if w.packets < 5000 {
			t.Errorf("%s sent %d packets", name, w.packets)
		}
		if w == down && runtime.GOOS == "linux" && w.together < w.packets/3 { // the rest are acknowledgements, and stragglers
			t.Errorf("of %d packets of the server's %d went with others", w.packets, w.together)
		}
		for i := range w.at {
			if chi := unlikely(&w.at[i]); chi > 400 {
				t.Errorf("byte %d of what %s sends is not as likely to be one as another: %.0f", i, name, chi)
			}
		}
		w.mu.Unlock()
	}
}

// watched is the server's sockets, or what counts for a client's: the bytes in each place of
// the packets that are sent.
type watched struct {
	*Sockets
	mu                sync.Mutex
	packets, together int // together, that others went with in one call
	at                [1200][256]int
}

func (w *watched) watch(b []byte, size int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(b) > size {
		w.together += (len(b) + size - 1) / size
	}
	for p := range slices.Chunk(b, size) {
		w.packets++
		for i, x := range p[:min(len(p), len(w.at))] {
			w.at[i][x]++
		}
	}
}

func (w *watched) WriteTo(p []byte, addr net.Addr) (int, error) {
	w.watch(p, len(p))
	return w.Sockets.WriteTo(p, addr)
}

func (w *watched) WriteSegments(b []byte, size int, addr net.Addr) error {
	w.watch(b, size)
	return w.Sockets.WriteSegments(b, size, addr)
}

type counted struct {
	net.PacketConn
	w *watched
}

func (c *counted) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.w.watch(p, len(p))
	return c.PacketConn.WriteTo(p, addr)
}

func selfsigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func BenchmarkScramble(b *testing.B) {
	for name, first := range map[string]byte{"a short header": 0x40, "a long header": 0xc0} {
		b.Run(name, func(b *testing.B) {
			s := Scramble(&nowhere{}, "pw")
			p := make([]byte, 1252)
			p[0] = first
			b.SetBytes(int64(len(p)))
			b.ReportAllocs()
			for b.Loop() {
				s.WriteTo(p, nil)
			}
		})
	}
}

type nowhere struct{ net.PacketConn }

func (*nowhere) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
