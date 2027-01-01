// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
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
// that. Nothing does of one that is dead, from the first on, by how many there were before.
type gate struct {
	opens []byte
	dead  func(before int) bool
	mu    sync.Mutex
	flows []*gateFlow
}

type gateFlow struct {
	from  netip.AddrPort
	port  int
	at    time.Time
	went  [][]byte // the first few packets
	open  bool
	dead  bool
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
					f = &gateFlow{from: from, port: port, at: time.Now(), open: bytes.HasPrefix(buf[:n], opens), far: far}
					flows[from] = f
					g.mu.Lock()
					f.dead = g.dead != nil && g.dead(len(g.flows))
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
				goes := !f.dead && (f.open || f.tries == 1)
				g.mu.Unlock()
				if goes {
					f.far.Write(buf[:n])
				}
			}
		}()
	}
	return g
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
// being a whole packet of QUIC's. Over HTTP/3 they are in turn, and over QUIC each is beside
// those before, all but the first over two ports at once.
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
		// How many flows there are behind each.
		least, most, each := 5*time.Second, 10*time.Second, [][2]int{{1, 1}, {1, 1}, {1, 1}, {1, 1}}
		if form == "quic:own" {
			// From the second connection on over two at once, and one more where nothing came for 0.6 s.
			least, most, each = 3600*time.Millisecond, 5*time.Second, [][2]int{{1, 2}, {2, 3}, {2, 3}, {2, 3}}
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
		if len(flows) == 0 || flows[0].back == 0 && form == "xhttp:h3-own" { // QUIC's is scrambled: no answer
			t.Fatalf("%s: %d flows, the first not answered", form, len(flows))
		}
		sizes := [][]int{{1213, 1213}, {30, 30}, {40, 60, 9, 9}, {33, 33, 10, 10}}
		behind, was := make([]int, len(list)), 0
		for n, f := range flows {
			i := slices.IndexFunc(sizes, func(of []int) bool {
				for j, k := 0, 0; j < len(of); j, k = j+2, k+1 {
					if k >= len(f.went) || len(f.went[k]) < of[j] || len(f.went[k]) > of[j+1] {
						return false
					}
				}
				return true
			})
			if i < was {
				t.Errorf("%s: a flow after those behind %q began with packets of %d bytes", form, list[was].Name, lengths(f.went))
				continue
			}
			if slices.ContainsFunc(flows[:n], func(o *gateFlow) bool { return o.from == f.from && (o.port == f.port || i != was) }) {
				t.Errorf("%s: %q goes from a port another went from", form, list[i].Name)
			}
			behind[i]++
			was = i
		}
		for i, n := range behind {
			if n < each[i][0] || n > each[i][1] {
				t.Errorf("%s: %d flows behind %q, not %v", form, n, list[i].Name, each[i])
			}
		}
		if last := flows[len(flows)-1].went; len(last) < 3 || string(last[0][:5]) != right || time.Since(time.Unix(int64(binary.BigEndian.Uint32(last[0][5:])), 0)) > time.Minute || len(last[2]) < 1200 {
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

func lengths(packets [][]byte) (out []int) {
	for _, p := range packets {
		out = append(out, len(p))
	}
	return out
}

// On a network where many a flow is dead from its beginning a connection over QUIC is made as soon
// as another that is begun beside it is answered, and not once QUIC gives the first up; and where
// nothing is answered at all it comes to nothing as soon as it ever did.
func TestQUICWhereFlowsAreDead(t *testing.T) {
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
	g := newGate(t, nil, quic)
	list := []firsts.Beginning{{Name: "one", Packets: []string{"<r 24>"}}}
	for _, tc := range []struct {
		way         string
		dead        func(before int) bool
		least, most time.Duration
		told        []string
	}{
		{"quic", func(int) bool { return false }, 0, time.Second, nil},
		{"quic", func(before int) bool { return before == 0 }, 600 * time.Millisecond, 1200 * time.Millisecond, nil},
		// The second goes over two at once, and the first of them is dead too; then both, and the
		// one more.
		{"quic:own", func(before int) bool { return before < 3 }, 1200 * time.Millisecond, 1800 * time.Millisecond, []string{"one made"}},
		{"quic:own", func(before int) bool { return before < 4 }, 1800 * time.Millisecond, 2400 * time.Millisecond, []string{"one made"}},
		{"quic:own", func(before int) bool { return before < 5 }, 2400 * time.Millisecond, 3400 * time.Millisecond, []string{"one made"}},
		{"quic", func(int) bool { return true }, 10 * time.Second, 11 * time.Second, nil},
	} {
		c, ok := ways[tc.way]
		if !ok {
			t.Fatalf("no way %s in %v", tc.way, ways)
		}
		g.mu.Lock()
		g.flows, g.dead = nil, tc.dead
		g.mu.Unlock()
		var told []string
		limits := udpway.NewLimits(udpway.Learned{}, nil, nil)
		env := wroteFor(list, &told)
		env.PortLimits = func() *udpway.Limits { return limits }
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		began := time.Now()
		ch, err := chain.Build(ctx, builtin.Registry(), env, c)
		took := time.Since(began)
		cancel()
		if took < tc.least || took > tc.most || (err == nil) != (tc.most < 10*time.Second) || !slices.Equal(told, tc.told) {
			t.Errorf("%s: %v after %v, want %v to %v; %d flows; told %q", tc.way, err, took, tc.least, tc.most, len(g.taken()), told)
		}
		if ch == nil {
			if n := len(g.taken()); n > 23 {
				t.Errorf("%d flows, where nothing is answered", n)
			}
			continue
		}
		got, err := fetch(t, ch, dest.URL)
		ch.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Errorf("%s: %d bytes, %v", tc.way, len(got), err)
		}
	}
}
