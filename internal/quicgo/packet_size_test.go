package quic

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// (This file is Novra's.)

// sized is a client's socket that keeps how large the packets are that go.
type sized struct {
	net.PacketConn
	mu   sync.Mutex
	most int
	all  int
}

func (s *sized) WriteTo(b []byte, to net.Addr) (int, error) {
	s.mu.Lock()
	s.most = max(s.most, len(b))
	s.all++
	s.mu.Unlock()
	return s.PacketConn.WriteTo(b, to)
}

// largest is that of those since it was last asked.
func (s *sized) largest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	most := s.most
	s.most = 0
	return most
}

// A server that was told so takes Initial packets of less than 1200 bytes, and no other does; and a
// connection's packets can be made smaller, and larger again, while it goes.
func TestSmallerPackets(t *testing.T) {
	for _, tc := range []struct {
		name         string
		least, first uint16
		made         bool
	}{
		{"both told", 800, 800, true},
		{"larger than the least", 800, 1000, true},
		{"the client alone", 0, 1000, false},
		{"too small", 1000, 800, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificateFor(t)}, NextProtos: []string{"t"}}, &Config{MinInitialPacketSize: tc.least})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			out := &sized{PacketConn: pc}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			soon := ctx
			if !tc.made {
				soon, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
				defer cancel()
			}
			conn, err := Dial(soon, out, ln.Addr(), &tls.Config{InsecureSkipVerify: true, ServerName: "t.test", NextProtos: []string{"t"}}, &Config{InitialPacketSize: tc.first, MinInitialPacketSize: tc.first})
			if most := out.largest(); most != int(tc.first) {
				t.Errorf("the first packets have %d bytes", most)
			}
			if !tc.made {
				if err == nil {
					t.Error("it was made")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "")
			far, err := ln.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				if str, err := far.AcceptStream(ctx); err == nil {
					io.Copy(str, str)
				}
			}()
			str, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			str.SetDeadline(time.Now().Add(10 * time.Second))
			said := make([]byte, 20_000)
			for _, most := range []int{0, 600, 700, 1300, 0} {
				conn.SetPacketSize(most)
				out.largest()
				if _, err := str.Write(said); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(str, make([]byte, len(said))); err != nil {
					t.Fatal(err)
				}
				if got, want := out.largest(), most; got != want && want > 0 || want == 0 && got < int(tc.first) {
					t.Errorf("with %d at the most the largest has %d bytes", most, got)
				}
			}
		})
	}
}
