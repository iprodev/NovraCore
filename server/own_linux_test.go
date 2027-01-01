// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
)

// gate is a network in front of ports of 127.0.0.1's, which are 127.0.0.2's on this side of
// it: a flow, from one of the client's sockets to one of the ports, goes through where its
// first packet begins with opens; of another its first packet alone does, and what answers
// that. most, if set, is how many bytes those of the client's may have that get through on one, by
// how many flows there were before it; 0, none does.
type gate struct {
	opens []byte
	most  func(before int) int
	mu    sync.Mutex
	flows []*gateFlow
}

type gateFlow struct {
	from  netip.AddrPort
	port  int
	at    time.Time
	went  [][]byte // the first few packets
	open  bool
	most  int // gate.most
	back  int // answers let back
	tries int // packets that came
	far   net.Conn
}

func newGate(t *testing.T, opens []byte, ports ...int) *gate {
	t.Helper()
	g := &gate{opens: opens}
	for _, port := range ports {
		near, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { near.Close() })
		go func() {
			flows, buf := map[netip.AddrPort]*gateFlow{}, make([]byte, 2048)
			for {
				n, from, err := near.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				f := flows[from]
				if f == nil {
					far, err := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", port))
					if err != nil {
						return
					}
					f = &gateFlow{from: from, port: port, at: time.Now(), open: bytes.HasPrefix(buf[:n], opens), most: len(buf), far: far}
					flows[from] = f
					g.mu.Lock()
					if g.most != nil {
						f.most = g.most(len(g.flows))
					}
					g.flows = append(g.flows, f)
					g.mu.Unlock()
					t.Cleanup(func() { far.Close() })
					go func() {
						b := make([]byte, 2048)
						for {
							n, err := far.Read(b)
							if err != nil {
								return
							}
							g.mu.Lock()
							f.back++
							g.mu.Unlock()
							near.WriteToUDPAddrPort(b[:n], from)
						}
					}()
				}
				g.mu.Lock()
				f.tries++
				if len(f.went) < 5 {
					f.went = append(f.went, bytes.Clone(buf[:n]))
				}
				goes := (f.open || f.tries == 1) && n <= f.most
				g.mu.Unlock()
				if goes {
					f.far.Write(buf[:n])
				}
			}
		}()
	}
	return g
}

// lets has the flows from now on be so (gate.most), and forgets those so far.
func (g *gate) lets(most func(before int) int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.flows, g.most = nil, most
}

// taken returns the flows so far, and forgets them.
func (g *gate) taken() []*gateFlow {
	g.mu.Lock()
	defer g.mu.Unlock()
	flows := g.flows
	g.flows = nil
	return flows
}

// wroteFor is what the engine gives a way for a network that list is written for, and what
// it is told of it.
func wroteFor(list []firsts.Beginning, told *[]string) transport.Env {
	var mu sync.Mutex
	return transport.Env{Firsts: func() transport.Firsts {
		return transport.Firsts{List: firsts.Read(list), Fared: func(name string, how transport.FirstFared, _ transport.Address) {
			mu.Lock()
			defer mu.Unlock()
			*told = append(*told, name+" "+[]string{"silent", "answered", "made"}[how])
		}}
	}}
}

// A network lets through only flows whose first packet begins in one way, which none of the
// forms in the link does. Behind packets written for it the ways over QUIC and HTTP/3 get
// through, whichever of four beginnings is the right one: each is tried with a connection of
// its own, from another port, and is not taken to get through where it is answered itself,
// being a whole packet of QUIC's. Over QUIC the next is tried beside the one before, and over HTTP/3 in
// its place.
func TestWaysBehindWhatIsWrittenForTheNetwork(t *testing.T) {
	const right = "NOVRA"
	quic, xhttp := freeUDPRange(t, 4), freePort(t, true)
	at := func(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundQUIC, Listen: at(quic), Address: at(quic), Name: "quic.novra.test", Ports: fmt.Sprintf("%d-%d", quic+1, quic+3), Obfs: "a password for packets", Forms: []string{"whole", "stun", "dns"}},
			Inbound{Type: InboundXHTTP, Listen: at(xhttp), Address: at(xhttp), Name: "h3.novra.test", Path: "/secret-path", HTTP3: true, HTTP3First: []string{"whole", "stun", "dns"}})
	})
	dest, body := payloadServer(t, 1<<18)
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var kinds []string
	by := map[string]config.Chain{}
	for _, c := range p.Chains {
		kind := strings.TrimSuffix(strings.TrimPrefix(c.Stages(), "relay > "), " > direct")
		if kinds = append(kinds, kind); strings.HasPrefix(kind, "quic") || strings.HasPrefix(kind, "xhttp:h3") {
			by[kind] = withOptions(t, c, func(o map[string]any) {
				o["server"] = strings.Replace(o["server"].(string), "127.0.0.1", "127.0.0.2", 1)
				if first := o["first"]; (first == "own") != strings.HasSuffix(kind, "own") {
					t.Errorf("%s: first is %v", kind, first)
				}
			})
		}
	}
	// After all others but DNS, wherever that is.
	if n := len(kinds); n < 3 || !slices.Equal(kinds[n-2:], []string{"quic:own", "xhttp:h3-own"}) {
		t.Fatalf("the ways in the link: %q", kinds)
	}
	last := []Inbound{ts.File().Inbounds[0], ts.File().Inbounds[2], ts.File().Inbounds[3], ts.File().Inbounds[1]}
	f := *ts.File()
	f.Inbounds = last
	if p, err := UserProfile(&f, ts.public, ts.pins(&f), nil, &f.Users[0]); err != nil || !p.Chains[len(p.Chains)-1].OverDNS() || !p.Chains[len(p.Chains)-2].BeginsWithOwn() || !p.Chains[len(p.Chains)-3].BeginsWithOwn() {
		t.Errorf("with DNS the last: %v", err)
	}

	list := []firsts.Beginning{
		{Name: "a whole packet", Packets: []string{"<b c01a2a3a4a08><r 8><b 08><r 8><r 1190>"}}, // of a version there is none of: QUIC says so
		{Name: "digits", Packets: []string{"<rd 30>"}},
		{Name: "noise", Packets: []string{"<r 40-60>", "<rc 9>"}},
		{Name: "the right one", Packets: []string{"<b 4e4f565241><t><r 24>", "<b ffff><n>"}},
	}
	g := newGate(t, []byte(right), quic, quic+1, quic+2, quic+3, xhttp)
	make := func(c config.Chain, list []firsts.Beginning) (*chain.Chain, []string, time.Duration, error) {
		var told []string
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		began := time.Now()
		ch, err := chain.Build(ctx, builtin.Registry(), wroteFor(list, &told), c)
		return ch, told, time.Since(began), err
	}
	var wg sync.WaitGroup
	for _, form := range []string{"quic", "quic:stun", "quic:dns", "xhttp:h3", "xhttp:h3-stun", "xhttp:h3-dns"} {
		c, ok := by[form]
		if !ok {
			t.Fatalf("no way %s in %q", form, kinds)
		}
		wg.Go(func() {
			if ch, err := build(t, c, 3*time.Second); err == nil {
				ch.Close()
				t.Errorf("%s got through the network", form)
			}
		})
	}
	wg.Wait()
	g.taken()
	for _, form := range []string{"quic:own", "xhttp:h3-own"} {
		c := by[form]
		if ch, told, _, err := make(c, nil); err == nil || len(told) > 0 {
			t.Errorf("%s, with nothing written: %v, %q", form, err, told)
			if ch != nil {
				ch.Close()
			}
		}
		if flows := g.taken(); len(flows) > 0 {
			t.Errorf("%s, with nothing written: %d flows", form, len(flows))
		}
		ch, told, took, err := make(c, list)
		if err != nil {
			t.Errorf("%s: %v after %v; told %q", form, err, took, told)
			continue
		}
		least, most := 5*time.Second, 10*time.Second
		if form == "quic:own" {
			least, most = 3600*time.Millisecond, 4600*time.Millisecond
		}
		if took < least || took > most || !slices.Equal(told, []string{"a whole packet silent", "digits silent", "noise silent", "the right one made"}) {
			t.Errorf("%s: made in %v; told %q", form, took, told)
		}
		if shows, ok := ch.Stages()[1].(transport.Shows); !ok || shows.Shown() != "the right one" {
			t.Errorf("%s: it does not say behind which it was made", form)
		}
		got, err := fetch(t, ch, dest.URL)
		ch.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Errorf("%s: %d bytes, %v", form, len(got), err)
		}
		flows := g.taken()
		if len(flows) != 4 || flows[0].back == 0 && form == "xhttp:h3-own" { // QUIC's is scrambled: no answer
			t.Fatalf("%s: %d flows, the first answered %d times", form, len(flows), flows[0].back)
		}
		sizes := [][]int{{1213, 1213}, {30, 30}, {40, 60, 9, 9}, {33, 33, 10, 10}}
		for i, f := range flows {
			for j, k := 0, 0; j < len(sizes[i]); j, k = j+2, k+1 {
				if k >= len(f.went) || len(f.went[k]) < sizes[i][j] || len(f.went[k]) > sizes[i][j+1] {
					t.Errorf("%s: the flow behind %q began with packets of %d bytes", form, list[i].Name, lengths(f.went))
					break
				}
			}
			if slices.ContainsFunc(flows[:i], func(o *gateFlow) bool { return o.from == f.from }) {
				t.Errorf("%s: %q goes from a port another went from", form, list[i].Name)
			}
		}
		if last := flows[3].went; len(last) < 3 || string(last[0][:5]) != right || time.Since(time.Unix(int64(binary.BigEndian.Uint32(last[0][5:])), 0)) > time.Minute || len(last[2]) < 1200 {
			t.Errorf("%s: behind the right one went %d", form, lengths(last))
		}
		// The right one alone, as it is taken first the next time.
		ch, told, took, err = make(c, list[3:])
		if err != nil || took > 2*time.Second || !slices.Equal(told, []string{"the right one made"}) {
			t.Errorf("%s, the right one first: %v after %v; told %q", form, err, took, told)
		}
		if ch != nil {
			ch.Close()
		}
		g.taken()
	}
	if packets := udpway.FirstPackets(udpway.FirstOwn); packets != nil {
		t.Error("packets for a network that nothing is written for")
	}
}

// uploaded has so many bytes go through ch to a server that says how many came.
func uploaded(t *testing.T, ch *chain.Chain, n int) error {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, k)
	}))
	defer srv.Close()
	resp, err := clientOver(t, ch).Post(srv.URL, "application/octet-stream", bytes.NewReader(make([]byte, n)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if said, err := io.ReadAll(resp.Body); err != nil || string(said) != fmt.Sprint(n) {
		return fmt.Errorf("%s bytes came: %w", said, err)
	}
	return nil
}

func lengths(packets [][]byte) (out []int) {
	for _, p := range packets {
		out = append(out, len(p))
	}
	return out
}

// gatedQUIC starts a server whose ways over QUIC go through the gate that it returns, and has each be
// made with env.
func gatedQUIC(t *testing.T) (g *gate, fetched func(ch *chain.Chain) error, made func(way string, env transport.Env) (*chain.Chain, time.Duration, error)) {
	t.Helper()
	quic := freeUDPRange(t, 1)
	at := fmt.Sprintf("127.0.0.1:%d", quic)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundQUIC, Listen: at, Address: at, Name: "quic.novra.test", Obfs: "a password for packets", Forms: []string{"whole"}})
	})
	dest, body := payloadServer(t, 1<<18)
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	ways := map[string]config.Chain{}
	for _, c := range p.Chains {
		if kind := strings.TrimSuffix(strings.TrimPrefix(c.Stages(), "relay > "), " > direct"); strings.HasPrefix(kind, "quic") {
			ways[kind] = withOptions(t, c, func(o map[string]any) {
				o["server"] = strings.Replace(o["server"].(string), "127.0.0.1", "127.0.0.2", 1)
			})
		}
	}
	fetched = func(ch *chain.Chain) error {
		got, err := fetch(t, ch, dest.URL)
		if err == nil && !bytes.Equal(got, body) {
			err = fmt.Errorf("%d bytes came", len(got))
		}
		return err
	}
	return newGate(t, nil, quic), fetched, func(way string, env transport.Env) (*chain.Chain, time.Duration, error) {
		t.Helper()
		c, ok := ways[way]
		if !ok {
			t.Fatalf("no way %s in %v", way, ways)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		began := time.Now()
		ch, err := chain.Build(ctx, builtin.Registry(), env, c)
		return ch, time.Since(began), err
	}
}

// On a network where flows are dead from their beginning a connection over QUIC is made as soon as
// another that is begun beside it is answered, and not once QUIC gives the first up; and where nothing is
// answered at all it comes to nothing as soon as it ever did.
func TestQUICWhereFlowsAreDead(t *testing.T) {
	g, fetched, made := gatedQUIC(t)
	for _, tc := range []struct {
		way         string
		dead        int // of the first so many flows none gets anything through
		least, most time.Duration
		told        []string
	}{
		{"quic", 0, 0, time.Second, nil},
		{"quic", 1, 1200 * time.Millisecond, 1800 * time.Millisecond, nil},
		{"quic:own", 3, 3600 * time.Millisecond, 4200 * time.Millisecond, []string{"one made"}},
		{"quic", 100, 10 * time.Second, 11 * time.Second, nil},
	} {
		g.lets(func(before int) int {
			if before < tc.dead {
				return 0
			}
			return 2048
		})
		var told []string
		ch, took, err := made(tc.way, wroteFor([]firsts.Beginning{{Name: "one", Packets: []string{"<r 24>"}}}, &told))
		if took < tc.least || took > tc.most || (err == nil) != (tc.dead < 100) || !slices.Equal(told, tc.told) {
			t.Errorf("%s: %v after %v, want %v to %v; told %q", tc.way, err, took, tc.least, tc.most, told)
		}
		if n := len(g.taken()); n > 8 {
			t.Errorf("%d flows", n)
		}
		if ch == nil {
			continue
		}
		if err := fetched(ch); err != nil {
			t.Errorf("%s: %v", tc.way, err)
		}
		ch.Close()
	}
}

// Where a network loses what a device sends in large packets a connection over QUIC is made all the same,
// with first packets that are small, and its others are made smaller once that is seen; the next
// connection begins with what was found.
func TestQUICWhereLargePacketsAreLost(t *testing.T) {
	g, fetched, made := gatedQUIC(t)
	const scrambling = udpway.Overhead
	g.lets(func(int) int { return 1100 + scrambling })
	sizes := udpway.NewSizes(udpway.Sized{}, nil, nil)
	env := transport.Env{Sizes: func() *udpway.Sizes { return sizes }}
	ch, took, err := made("quic", env)
	if err != nil || took < 1200*time.Millisecond || took > 1800*time.Millisecond {
		t.Fatalf("%v after %v", err, took)
	}
	defer ch.Close()
	flows := g.taken()
	if len(flows) != 2 || len(flows[0].went[0]) != udpway.PacketMost+scrambling || len(flows[1].went[0]) != udpway.PacketLeast+scrambling {
		t.Errorf("%d flows, the first packets of %d and %d bytes", len(flows), lengths(flows[0].went), lengths(flows[len(flows)-1].went))
	}
	began := time.Now()
	if err := uploaded(t, ch, 1<<20); err != nil {
		t.Errorf("an upload: %v", err)
	}
	if took := time.Since(began); took > 8*time.Second || sizes.Size() != udpway.PacketLeast {
		t.Errorf("an upload took %v; packets have %d bytes", took, sizes.Size())
	}
	g.taken()
	next, took, err := made("quic", env)
	if err != nil || took > time.Second {
		t.Fatalf("the next: %v after %v", err, took)
	}
	defer next.Close()
	if flows := g.taken(); len(flows) != 1 || len(flows[0].went[0]) != udpway.PacketLeast+scrambling {
		t.Errorf("the next: %d flows, the first packets of %d bytes", len(flows), lengths(flows[0].went))
	}
	began = time.Now()
	if err := uploaded(t, next, 1<<20); err != nil || time.Since(began) > 2*time.Second {
		t.Errorf("the next: an upload: %v after %v", err, time.Since(began))
	}
	if err := fetched(next); err != nil {
		t.Error(err)
	}
}
