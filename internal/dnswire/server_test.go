// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/transport"
)

// udpLink is a link to one fixed UDP address, like the DNS carrier.
type udpLink struct {
	*net.UDPConn
	to *net.UDPAddr
}

func (l udpLink) WriteTo(p []byte, _ net.Addr) (int, error) { return l.UDPConn.WriteTo(p, l.to) }

func startServer(t *testing.T, p Profile) (*Server, *net.UDPAddr) {
	t.Helper()
	srv, udp, _ := startServerOn(t, p, false)
	return srv, udp
}

// startServerOn starts a server on UDP and, if asked, on TCP as well.
func startServerOn(t *testing.T, p Profile, tcp bool) (*Server, *net.UDPAddr, *net.TCPAddr) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	cfg := ServerConfig{
		Zone:          mustZone(t, "t.example.com"),
		Profile:       p,
		ResponseDelay: 200 * time.Millisecond,
	}
	var tcpAddr *net.TCPAddr
	if tcp {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Listener = ln
		tcpAddr = ln.Addr().(*net.TCPAddr)
	}
	srv, err := NewServer(conn, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return srv, conn.LocalAddr().(*net.UDPAddr), tcpAddr
}

func dialLink(t *testing.T, to *net.UDPAddr) udpLink {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return udpLink{c, to}
}

// exchange sends one raw query and returns the parsed response header and
// answer count.
func exchange(t *testing.T, to *net.UDPAddr, q []byte) (dnsmessage.Header, int) {
	t.Helper()
	link := dialLink(t, to)
	defer link.Close()
	if _, err := link.WriteTo(q, nil); err != nil {
		t.Fatal(err)
	}
	link.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := link.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no response: %v", err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	p.SkipAllQuestions()
	answers, _ := p.AllAnswers()
	return h, len(answers)
}

// dialTCP connects to a server's TCP side.
func dialTCP(t *testing.T, to *net.TCPAddr) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", to.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	return conn
}

func writeFrame(t *testing.T, conn net.Conn, msg []byte) {
	t.Helper()
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)); err != nil {
		t.Fatal(err)
	}
}

// readFrame returns the header and answer count of the next response on a
// TCP connection.
func readFrame(t *testing.T, conn net.Conn) (dnsmessage.Header, int) {
	t.Helper()
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		t.Fatalf("no response: %v", err)
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, msg); err != nil {
		t.Fatalf("short response: %v", err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		t.Fatal(err)
	}
	p.SkipAllQuestions()
	answers, _ := p.AllAnswers()
	return h, len(answers)
}

func rawQuery(t *testing.T, name string, typ dnsmessage.Type, edns int) []byte {
	t.Helper()
	return rawQueryID(t, 7, name, typ, edns)
}

func rawQueryID(t *testing.T, id uint16, name string, typ dnsmessage.Type, edns int) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
	if edns > 0 {
		b.StartAdditionals()
		var opt dnsmessage.ResourceHeader
		opt.SetEDNS0(edns, dnsmessage.RCodeSuccess, false)
		b.OPTResource(opt, dnsmessage.OPTResource{})
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestServerAnswersLikeAnAuthoritativeServer(t *testing.T) {
	_, addr := startServer(t, Native)
	poll := Native.AppendUpstream(nil, NewClientID(), false, nil)
	tunnel, _ := fullShape.encode(poll, mustZone(t, "t.example.com"))
	// The same as versions before v0.97.0 wrote it.
	base32Name := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(poll)) + ".t.example.com."

	tests := []struct {
		name    string
		query   []byte
		rcode   dnsmessage.RCode
		aa      bool
		answers int
	}{
		{"outside the zone", rawQuery(t, "example.org.", dnsmessage.TypeA, 1232), dnsmessage.RCodeRefused, false, 0},
		{"zone apex", rawQuery(t, "t.example.com.", dnsmessage.TypeSOA, 1232), dnsmessage.RCodeSuccess, true, 0},
		{"other type inside", rawQuery(t, "x.t.example.com.", dnsmessage.TypeA, 1232), dnsmessage.RCodeSuccess, true, 0},
		{"not a tunnel's name", rawQuery(t, "0ot-0ne.t.example.com.", dnsmessage.TypeTXT, 1232), dnsmessage.RCodeNameError, true, 0},
		{"a tunnel's name of before", rawQuery(t, base32Name, dnsmessage.TypeTXT, 1232), dnsmessage.RCodeNameError, true, 0},
		{"a tunnel's name of before, for AAAA", rawQuery(t, base32Name, dnsmessage.TypeAAAA, 1232), dnsmessage.RCodeSuccess, true, 0},
		{"not tunnel data", rawQuery(t, "aaaa.t.example.com.", dnsmessage.TypeTXT, 1232), dnsmessage.RCodeNameError, true, 0},
		{"no EDNS", rawQuery(t, tunnel.String(), dnsmessage.TypeTXT, 0), dnsmessage.RCodeFormatError, true, 0},
		{"tunnel poll", rawQuery(t, tunnel.String(), dnsmessage.TypeTXT, 1232), dnsmessage.RCodeSuccess, true, 1},
		// The same over AAAA. There, a name that does not decode has no
		// data rather than not existing: it may be the end of a longer
		// name that a minimising resolver asks about first.
		{"tunnel poll for AAAA", rawQuery(t, tunnel.String(), dnsmessage.TypeAAAA, 1232), dnsmessage.RCodeSuccess, true, 1},
		{"not tunnel data for AAAA", rawQuery(t, "aaaa.t.example.com.", dnsmessage.TypeAAAA, 1232), dnsmessage.RCodeSuccess, true, 0},
		{"tunnel poll for A", rawQuery(t, tunnel.String(), dnsmessage.TypeA, 1232), dnsmessage.RCodeSuccess, true, 1},
		{"not tunnel data for A", rawQuery(t, "a.t.example.com.", dnsmessage.TypeA, 1232), dnsmessage.RCodeSuccess, true, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, answers := exchange(t, addr, tt.query)
			if h.RCode != tt.rcode || h.Authoritative != tt.aa || answers != tt.answers || h.ID != 7 {
				t.Errorf("got rcode %v aa %v answers %d id %d; want %v %v %d 7",
					h.RCode, h.Authoritative, answers, h.ID, tt.rcode, tt.aa, tt.answers)
			}
		})
	}
}

// TestTheServerTurnsAwayAnOlderClient: a query in the format before this
// one, as an older client makes it, is turned away whole, as a name that
// is no tunnel's: nothing it carries is delivered, and no session is
// made for it. A query in this format, sent beside it, is read.
func TestTheServerTurnsAwayAnOlderClient(t *testing.T) {
	srv, addr := startServer(t, Native)
	z := mustZone(t, "t.example.com")
	// Version 1: hdr 0x20, a client ID of two bytes, a nonce of two, then
	// packets. The second is one that read as this version, a client ID
	// of four bytes, would be whole: two empty packets and "hello" there,
	// a nonce of two zeros and "hello" here.
	for _, old := range [][]byte{
		{0x20, 0xab, 0xcd, 0x12, 0x34, 5, 'h', 'e', 'l', 'l', 'o'},
		{0x20, 0xab, 0xcd, 0x12, 0x34, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'},
	} {
		name, err := fullShape.encode(old, z)
		if err != nil {
			t.Fatal(err)
		}
		if h, answers := exchange(t, addr, rawQuery(t, name.String(), dnsmessage.TypeTXT, 1232)); h.RCode != dnsmessage.RCodeNameError || answers != 0 {
			t.Errorf("an older client's query (% x) in TXT: rcode %v with %d answers; want %v, none", old, h.RCode, answers, dnsmessage.RCodeNameError)
		}
		if h, answers := exchange(t, addr, rawQuery(t, name.String(), dnsmessage.TypeA, 1232)); h.RCode != dnsmessage.RCodeSuccess || answers != 0 {
			t.Errorf("an older client's query (% x) in A: rcode %v with %d answers; want no data", old, h.RCode, answers)
		}
	}
	sessions := srv.Sessions()
	sessions.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 64)
	if n, from, err := sessions.ReadFrom(buf); err == nil {
		t.Fatalf("delivered %q from %v", buf[:n], from)
	}
	srv.sessions.mu.Lock()
	made := len(srv.sessions.clients)
	srv.sessions.mu.Unlock()
	if made != 0 {
		t.Fatalf("%d sessions made", made)
	}

	name, err := fullShape.encode(Native.AppendUpstream(nil, NewClientID(), false, [][]byte{[]byte("hello")}), z)
	if err != nil {
		t.Fatal(err)
	}
	if h, answers := exchange(t, addr, rawQuery(t, name.String(), dnsmessage.TypeTXT, 1232)); h.RCode != dnsmessage.RCodeSuccess || answers != 1 {
		t.Errorf("a query of this format: rcode %v with %d answers", h.RCode, answers)
	}
	sessions.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := sessions.ReadFrom(buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("a query of this format delivered %q, %v", buf[:n], err)
	}
}

func TestServerOverTCP(t *testing.T) {
	_, udp, tcp := startServerOn(t, Native, true)
	zone := mustZone(t, "t.example.com")
	poll := func() string {
		name, _ := fullShape.encode(Native.AppendUpstream(nil, NewClientID(), false, nil), zone)
		return name.String()
	}

	t.Run("answers out of order", func(t *testing.T) {
		// A poll waits for data; the queries behind it on the same
		// connection are answered meanwhile.
		conn := dialTCP(t, tcp)
		writeFrame(t, conn, rawQueryID(t, 1, poll(), dnsmessage.TypeTXT, 1232))
		writeFrame(t, conn, rawQueryID(t, 2, "x.t.example.com.", dnsmessage.TypeA, 1232))
		writeFrame(t, conn, rawQueryID(t, 3, "example.org.", dnsmessage.TypeA, 1232))
		want := []struct {
			id      uint16
			rcode   dnsmessage.RCode
			answers int
		}{{2, dnsmessage.RCodeSuccess, 0}, {3, dnsmessage.RCodeRefused, 0}, {1, dnsmessage.RCodeSuccess, 1}}
		for _, w := range want {
			h, answers := readFrame(t, conn)
			if h.ID != w.id || h.RCode != w.rcode || answers != w.answers || h.Truncated {
				t.Errorf("got id %d rcode %v answers %d tc %v; want %d %v %d", h.ID, h.RCode, answers, h.Truncated, w.id, w.rcode, w.answers)
			}
		}
	})

	t.Run("truncates over UDP what only fits TCP", func(t *testing.T) {
		// A requester without EDNS(0) cannot take a full answer over
		// UDP. It is told to come back over TCP, where it gets one.
		q := rawQuery(t, poll(), dnsmessage.TypeTXT, 0)
		h, answers := exchange(t, udp, q)
		if !h.Truncated || h.RCode != dnsmessage.RCodeSuccess || answers != 0 || !h.Authoritative {
			t.Errorf("over UDP: tc %v rcode %v answers %d aa %v; want a truncated empty answer", h.Truncated, h.RCode, answers, h.Authoritative)
		}
		conn := dialTCP(t, tcp)
		writeFrame(t, conn, q)
		h, answers = readFrame(t, conn)
		if h.Truncated || h.RCode != dnsmessage.RCodeSuccess || answers != 1 {
			t.Errorf("over TCP: tc %v rcode %v answers %d; want one answer", h.Truncated, h.RCode, answers)
		}
	})

	t.Run("closes on a message no query can be", func(t *testing.T) {
		conn := dialTCP(t, tcp)
		conn.Write(binary.BigEndian.AppendUint16(nil, maxMessageSize+1))
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("read after an oversized length: %v, want EOF", err)
		}
	})

	t.Run("many connections at once", func(t *testing.T) {
		query := rawQuery(t, "x.t.example.com.", dnsmessage.TypeA, 1232)
		frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
		errs := make(chan error, 32)
		for i := 0; i < 32; i++ {
			conn := dialTCP(t, tcp)
			go func() {
				// Four queries in one write, then four answers.
				if _, err := conn.Write(bytes.Repeat(frame, 4)); err != nil {
					errs <- err
					return
				}
				for j := 0; j < 4; j++ {
					var size [2]byte
					if _, err := io.ReadFull(conn, size[:]); err != nil {
						errs <- err
						return
					}
					if _, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint16(size[:]))); err != nil {
						errs <- err
						return
					}
				}
				errs <- nil
			}()
		}
		for i := 0; i < 32; i++ {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}
	})
}

func TestServerMTUFitsTheLongestQuery(t *testing.T) {
	srv, _ := startServer(t, Native)
	if srv.MaxPacketSize() < 900 {
		t.Errorf("downstream MTU %d is unexpectedly small", srv.MaxPacketSize())
	}
}

// TestTunnelBothWays runs a client and a server over loopback UDP and moves
// packets in both directions, for both profiles.
func TestTunnelBothWays(t *testing.T) {
	for _, tc := range []struct {
		p       Profile
		stealth bool
		record  Record
	}{
		{Native, false, RecordTXT}, {Native, true, RecordTXT},
		{Native, false, RecordAAAA}, {Native, true, RecordAAAA},
		{Native, false, RecordA}, {Native, true, RecordA},
	} {
		p := tc.p
		name := p.Name() + " " + tc.record.String()
		if tc.stealth {
			name += " stealth"
		}
		t.Run(name, func(t *testing.T) {
			srv, addr := startServer(t, p)
			client, err := NewClientConn(dialLink(t, addr), ClientConfig{
				Zone: mustZone(t, "t.example.com"), Profile: p, Stealth: tc.stealth, Record: tc.record,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			sessions := srv.Sessions()

			const n = 40
			// Upstream: the server must see every packet, from one client.
			go func() {
				for i := 0; i < n; i++ {
					client.WriteTo([]byte(fmt.Sprintf("up %02d", i)), nil)
					time.Sleep(5 * time.Millisecond)
				}
			}()
			var from net.Addr
			seen := map[string]bool{}
			buf := make([]byte, 2048)
			sessions.SetReadDeadline(time.Now().Add(10 * time.Second))
			for len(seen) < n {
				m, a, err := sessions.ReadFrom(buf)
				if err != nil {
					t.Fatalf("server read after %d packets: %v", len(seen), err)
				}
				if from != nil && a != from {
					t.Fatalf("packets from two client addresses: %v and %v", from, a)
				}
				from = a
				seen[string(buf[:m])] = true
			}

			// Downstream: large packets, more than one per response.
			// The server knows what fits in this client's answers.
			size := srv.MaxPacketSizeFor(from)
			if (tc.record != RecordTXT) != (size < srv.MaxPacketSize()) || size < 150 {
				t.Errorf("packet size for this client %d, for TXT %d", size, srv.MaxPacketSize())
			}
			big := bytes.Repeat([]byte("d"), size/3)
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < n; i++ {
					sessions.WriteTo(append([]byte{byte(i)}, big...), from)
				}
			}()
			got := map[byte]bool{}
			client.SetReadDeadline(time.Now().Add(15 * time.Second))
			for len(got) < n {
				m, a, err := client.ReadFrom(buf)
				if err != nil {
					t.Fatalf("client read after %d packets: %v", len(got), err)
				}
				if _, ok := a.(transport.PeerAddr); !ok || m != len(big)+1 {
					t.Fatalf("client read %d bytes from %v", m, a)
				}
				got[buf[0]] = true
			}
			wg.Wait()
		})
	}
}

// A server sizes a client's packets by the type of its first queries. Asked
// afterwards in a less roomy type, it holds back those that fit no answer
// in it, and lets what fits by them, however many they are; asked in the
// first type again, it sends them too.
func TestPacketsThatFitNoAnswerLetTheOthersBy(t *testing.T) {
	srv, addr, got := startTwinServer(t, 300*time.Millisecond, 0)
	id := clientID()
	link := dialLink(t, addr)
	defer link.Close()
	ask := func(rec Record, packets ...[]byte) [][]byte {
		t.Helper()
		name, err := fullShape.encode(Native.AppendUpstream(nil, id, false, packets), mustZone(t, "t.example.com"))
		if err != nil {
			t.Fatal(err)
		}
		q, err := buildQuery(name, rec)
		if err != nil {
			t.Fatal(err)
		}
		link.WriteTo(q, nil)
		answered, _ := answerOn(t, link, 3*time.Second)
		return answered
	}
	ask(RecordTXT, []byte("hello"))
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not get the client's packet")
	}
	size := srv.MaxPacketSizeFor(ClientAddr(id))
	const big = 100
	for i := range big {
		srv.Sessions().WriteTo(append([]byte{byte(i)}, bytes.Repeat([]byte("d"), size-1)...), ClientAddr(id))
	}
	for i := range 5 {
		small := fmt.Sprintf("small %d", i)
		srv.Sessions().WriteTo([]byte(small), ClientAddr(id))
		if ps := ask(RecordA); len(ps) != 1 || string(ps[0]) != small {
			t.Fatalf("asked in A, the server answered with %d packets %.20q, not the one that fits", len(ps), ps)
		}
	}
	for i := range big {
		if ps := ask(RecordTXT); len(ps) != 1 || ps[0][0] != byte(i) || len(ps[0]) != size {
			t.Fatalf("asked in TXT again, answer %d holds %d packets", i, len(ps))
		}
	}
}
