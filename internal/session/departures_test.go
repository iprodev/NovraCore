// SPDX-License-Identifier: AGPL-3.0-or-later

package session_test

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/rand"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/kcp"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

// slowLine is a resolver in front of the tunnel's server at upstream that
// takes delay to pass each packet on, each way, and loses loss of them.
func slowLine(t *testing.T, upstream string, delay time.Duration, loss float64) string {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	to, err := net.ResolveUDPAddr("udp", upstream)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	rnd := rand.New(rand.NewSource(1))
	lost := func() bool { mu.Lock(); defer mu.Unlock(); return rnd.Float64() < loss }
	backs := map[string]*net.UDPConn{}
	t.Cleanup(func() {
		front.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, b := range backs {
			b.Close()
		}
	})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mu.Lock()
			back := backs[from.String()]
			if back == nil {
				if back, err = net.DialUDP("udp", nil, to); err != nil {
					mu.Unlock()
					continue
				}
				backs[from.String()] = back
				go func() {
					buf := make([]byte, 4096)
					for {
						n, err := back.Read(buf)
						if err != nil {
							return
						}
						if lost() {
							continue
						}
						p := append([]byte(nil), buf[:n]...)
						time.AfterFunc(delay, func() { front.WriteToUDP(p, from) })
					}
				}()
			}
			mu.Unlock()
			if lost() {
				continue
			}
			p := append([]byte(nil), buf[:n]...)
			time.AfterFunc(delay, func() { back.Write(p) })
		}
	}()
	return front.LocalAddr().String()
}

// segments counts the copies of each segment of data KCP wrote to a link
// (put), and of those that left its queue (went), by conversation and
// number.
type segments struct {
	mu        sync.Mutex
	put, went map[uint64]int
}

func newSegments() *segments { return &segments{put: map[uint64]int{}, went: map[uint64]int{}} }

func (s *segments) add(to map[uint64]int, p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(p) >= 24 {
		n := int(binary.LittleEndian.Uint32(p[20:24]))
		if n > len(p)-24 {
			return
		}
		if p[4] == 81 {
			to[uint64(binary.LittleEndian.Uint32(p[0:4]))<<32|uint64(binary.LittleEndian.Uint32(p[12:16]))]++
		}
		p = p[24+n:]
	}
}

// again is how many copies of segments there were over the first of each.
func (s *segments) again(of map[uint64]int) (again, segs int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range of {
		again += n - 1
	}
	return again, len(of)
}

// countedLink is a link whose segments are counted. It tells the session
// over it of departures (transport.Departures) only as departingLink.
type countedLink struct {
	net.PacketConn
	n *segments
}

func (l *countedLink) WriteTo(p []byte, to net.Addr) (int, error) {
	l.n.add(l.n.put, p)
	return l.PacketConn.WriteTo(p, to)
}

func (l *countedLink) MaxPacketSize() int {
	if s, ok := l.PacketConn.(transport.PacketSizer); ok {
		return s.MaxPacketSize()
	}
	return 0
}

func (l *countedLink) ClassifyWith(classify func([]byte) transport.PacketClass) {
	l.PacketConn.(transport.Classifier).ClassifyWith(classify)
}

type departingLink struct{ *countedLink }

func (l departingLink) OnLeave(left func(net.Addr, []byte, time.Duration)) {
	l.PacketConn.(transport.Departures).OnLeave(func(to net.Addr, p []byte, waited time.Duration) {
		l.n.add(l.n.went, p)
		left(to, p, waited)
	})
}

func (l departingLink) Holds(to net.Addr, key uint64) bool {
	return l.PacketConn.(transport.Departures).Holds(to, key)
}

func counted(pc net.PacketConn, departures bool, n *segments) net.PacketConn {
	l := &countedLink{pc, n}
	if departures {
		return departingLink{l}
	}
	pc.(transport.Departures).OnLeave(func(_ net.Addr, p []byte, _ time.Duration) { n.add(n.went, p) })
	return l
}

// countedStage is a stage whose links are counted.
type countedStage struct {
	transport.Stage
	departures bool
	n          *segments
}

func (s countedStage) OpenLink(ctx context.Context) (net.PacketConn, error) {
	pc, err := s.Stage.(transport.Linker).OpenLink(ctx)
	if err != nil {
		return nil, err
	}
	return counted(pc, s.departures, s.n), nil
}

// overASlowLine is what a download of size bytes over DNS, through a line
// of 300 ms round trips that loses 10% each way, at 20 queries a second,
// came to: the timeouts each end's KCP had at its end, and the copies of
// segments each sent over the first, put in its queue and gone from it.
type overASlowLine struct {
	clientRTO, serverRTO   uint32
	clientSRTT, serverSRTT int32
	down, up               *segments
	took                   time.Duration
	snmp                   *kcp.Snmp
}

func downloadOverASlowLine(t *testing.T, departures bool, size int) overASlowLine {
	t.Helper()
	r := overASlowLine{down: newSegments(), up: newSegments()}
	var mu sync.Mutex
	var client, server *kcp.UDPSession
	*session.KCPOpened = func(conn *kcp.UDPSession, atServer bool) {
		mu.Lock()
		defer mu.Unlock()
		if atServer {
			server = conn
		} else {
			client = conn
		}
	}
	t.Cleanup(func() { *session.KCPOpened = nil })

	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	z, _ := dnswire.ParseZone(zone)
	srv, err := dnswire.NewServer(conn, dnswire.ServerConfig{Zone: z, Profile: dnswire.Native, ResponseDelay: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); srv.Serve(ctx) }()
	go func() {
		defer wg.Done()
		b := newBook()
		b.keyless = true
		cfg := session.ServerConfig{PrivateKey: priv, Gate: b.gate, MTU: srv.MaxPacketSize()}
		// Each stream is sent as many bytes as it asks for.
		session.Serve(ctx, counted(srv.Sessions(), departures, r.down), cfg, func(_ context.Context, c net.Conn) {
			var n uint32
			if binary.Read(c, binary.BigEndian, &n) == nil {
				c.Write(make([]byte, n))
			}
			io.Copy(io.Discard, c)
		})
	}()
	t.Cleanup(func() { cancel(); wg.Wait() })
	addr := slowLine(t, conn.LocalAddr().String(), 150*time.Millisecond, 0.1)

	opts := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	c, err := carrier.DNSSpec.New(ctx, transport.Env{}, nil, opts(map[string]any{"resolvers": []string{addr}, "rate_limit": 20}))
	if err != nil {
		t.Fatal(err)
	}
	w, err := dnswire.StageSpec.New(ctx, transport.Env{}, c, opts(map[string]any{"zone": zone, "profile": "native"}))
	if err != nil {
		t.Fatal(err)
	}
	s, err := session.NoiseKCPSpec.New(ctx, transport.Env{}, countedStage{w, departures, r.up}, opts(map[string]any{"server_key": noise.FormatKey(pub)}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	snmp := kcp.DefaultSnmp.Copy()
	dl, cancelDL := context.WithTimeout(ctx, 3*time.Minute)
	defer cancelDL()
	start := time.Now()
	stream, err := s.(transport.Tunneler).OpenStream(dl)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	context.AfterFunc(dl, func() { stream.Close() })
	binary.Write(stream, binary.BigEndian, uint32(size))
	if _, err := io.ReadFull(stream, make([]byte, size)); err != nil {
		t.Fatalf("the download stopped after %v: %v", time.Since(start), err)
	}
	r.took = time.Since(start)
	after := kcp.DefaultSnmp.Copy()
	r.snmp = &kcp.Snmp{LostSegs: after.LostSegs - snmp.LostSegs, EarlyRetransSegs: after.EarlyRetransSegs - snmp.EarlyRetransSegs,
		FastRetransSegs: after.FastRetransSegs - snmp.FastRetransSegs, RetransSegs: after.RetransSegs - snmp.RetransSegs, OutSegs: after.OutSegs - snmp.OutSegs}
	mu.Lock()
	defer mu.Unlock()
	if client == nil || server == nil {
		t.Fatal("the sessions were not seen")
	}
	r.clientRTO, r.serverRTO = client.GetRTO(), server.GetRTO()
	r.clientSRTT, r.serverSRTT = client.GetSRTT(), server.GetSRTT()
	return r
}

// The server's KCP measures round trips from when its packets go, not from
// when they were put in a queue that waits for queries, and does not send
// again what still waits there: its timeout, which a silence starts from, is
// near the app's, and it sends no more copies than before.
func TestTheServersTimerIsNearTheApps(t *testing.T) {
	const size = 96 << 10
	before := downloadOverASlowLine(t, false, size)
	now := downloadOverASlowLine(t, true, size)
	for _, r := range []struct {
		name string
		overASlowLine
	}{{"without departures", before}, {"with them", now}} {
		downAgain, downSegs := r.down.again(r.down.went)
		downPutAgain, _ := r.down.again(r.down.put)
		upAgain, upSegs := r.up.again(r.up.went)
		t.Logf("%s: took %v; timeouts: app %d ms, server %d ms (round trips %d, %d); "+
			"segments sent again: down %d of %d (put %d), up %d of %d",
			r.name, r.took.Round(100*time.Millisecond), r.clientRTO, r.serverRTO, r.clientSRTT, r.serverSRTT,
			downAgain, downSegs, downPutAgain, upAgain, upSegs)
		t.Logf("  snmp: out %d, again %d: timeout %d, early %d, fast %d", r.snmp.OutSegs, r.snmp.RetransSegs, r.snmp.LostSegs, r.snmp.EarlyRetransSegs, r.snmp.FastRetransSegs)
	}
	if now.serverRTO > 2*now.clientRTO+300 {
		t.Errorf("the server's timeout is %d ms, the app's %d", now.serverRTO, now.clientRTO)
	}
	nowAgain, _ := now.down.again(now.down.went)
	beforeAgain, _ := before.down.again(before.down.went)
	if nowAgain > beforeAgain+beforeAgain/10+5 {
		t.Errorf("the server sent %d segments again, %d before", nowAgain, beforeAgain)
	}
}
