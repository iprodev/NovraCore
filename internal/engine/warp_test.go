// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/stunmsg"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp/places"
)

// What a network does with a connection, or a flow, by how it begins: lets it be
// (free), lets so many bytes or datagrams of it through and then no more, without a
// word, or resets it.
const (
	free  = -1
	reset = -2
)

// nameIn is the server name a ClientHello asks for, and whether that is whole.
func nameIn(first []byte) (name string, whole bool) {
	tls.Server(readOnly{Reader: bytes.NewReader(first)}, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		name, whole = h.ServerName, true
		return nil, io.EOF
	}}).Handshake()
	return name, whole
}

type readOnly struct {
	net.Conn
	io.Reader
}

func (r readOnly) Read(b []byte) (int, error)     { return r.Reader.Read(b) }
func (readOnly) Write(b []byte) (int, error)      { return len(b), nil }
func (readOnly) SetDeadline(time.Time) error      { return nil }
func (readOnly) SetReadDeadline(time.Time) error  { return nil }
func (readOnly) SetWriteDeadline(time.Time) error { return nil }
func (readOnly) Close() error                     { return nil }
func (readOnly) LocalAddr() (a net.Addr)          { return &net.TCPAddr{} }
func (readOnly) RemoteAddr() (a net.Addr)         { return &net.TCPAddr{} }

// overTCP is a network before addr, which goes by the name a connection shows.
type overTCP struct {
	at netip.AddrPort
	mu sync.Mutex
	// names are those shown, in order.
	names []string
}

func (n *overTCP) shown() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.names)
}

func newOverTCP(t *testing.T, addr string, fate func(name string) int) *overTCP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	n := &overTCP{at: netip.MustParseAddrPort(ln.Addr().String())}
	pass := func(c net.Conn) {
		defer c.Close()
		var first []byte
		buf := make([]byte, 4096)
		name, whole := "", false
		for !whole {
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			k, err := c.Read(buf)
			if err != nil {
				return
			}
			first = append(first, buf[:k]...)
			name, whole = nameIn(first)
		}
		c.SetReadDeadline(time.Time{})
		n.mu.Lock()
		n.names = append(n.names, name)
		n.mu.Unlock()
		most := fate(name)
		if most == reset {
			c.(*net.TCPConn).SetLinger(0)
			return
		}
		up, err := net.Dial("tcp", addr)
		if err != nil {
			return
		}
		defer up.Close()
		go func() {
			io.Copy(up, io.MultiReader(bytes.NewReader(first), c))
			up.Close()
		}()
		if most == free {
			io.Copy(c, up)
			return
		}
		io.CopyN(c, up, int64(most))
		io.Copy(io.Discard, up) // and nothing more gets through
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go pass(c)
		}
	}()
	return n
}

// newOverUDP is a network before addr, which goes by the first datagram of a flow,
// and lets so many through, both ways together.
func newOverUDP(t *testing.T, addr string, fate func(first []byte) int) netip.AddrPort {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	to, _ := net.ResolveUDPAddr("udp", addr)
	type flow struct {
		up   *net.UDPConn
		left atomic.Int64
		free bool
	}
	may := func(f *flow) bool { return f.free || f.left.Add(-1) >= 0 }
	flows := map[string]*flow{}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			f := flows[from.String()]
			if f == nil {
				most := fate(buf[:n])
				f = &flow{free: most == free}
				f.left.Store(int64(most))
				if f.up, err = net.DialUDP("udp", nil, to); err != nil {
					continue
				}
				t.Cleanup(func() { f.up.Close() })
				flows[from.String()] = f
				go func() {
					b := make([]byte, 2048)
					for {
						n, err := f.up.Read(b)
						if err != nil {
							return
						}
						if may(f) {
							front.WriteToUDP(b[:n], from)
						}
					}
				}()
			}
			if may(f) {
				f.up.Write(buf[:n])
			}
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).AddrPort()
}

// calls lets a flow that begins as a call be, and 16 datagrams of any other
// through.
func calls(first []byte) int {
	if stunmsg.Is(first) {
		return free
	}
	return 16
}

// warpBench is an engine whose lists of where WARP is looked for name stand-ins.
type warpBench struct {
	e        *Engine
	st       *store.Store
	logged   *lockedBuffer
	settings config.Settings
	network  atomic.Pointer[string]
}

func newWARPBench(t *testing.T, lists places.Lists) *warpBench {
	t.Helper()
	settle := discover.Settle
	discover.Settle = 300 * time.Millisecond
	setKnobs(func() { provesSilent, provesDoubt = 800*time.Millisecond, 400*time.Millisecond })
	t.Cleanup(func() {
		discover.Settle = settle
		setKnobs(func() { provesSilent, provesDoubt = 2500*time.Millisecond, 1200*time.Millisecond })
	})
	reg := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exit.WarpWGSpec, exit.WarpMASQUESpec, exit.WarpMASQUEH2Spec} {
		if err := reg.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := &warpBench{st: st, logged: &lockedBuffer{}}
	b.on("net-1")
	b.e = New(Config{
		Registry: reg, Memory: st, Network: func() string { return *b.network.Load() },
		Logger: slog.New(slog.NewTextHandler(b.logged, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.e.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	b.settings = config.DefaultSettings()
	b.settings.SOCKS5.Listen = "127.0.0.1:0"
	b.settings.Health.Targets = []string{"10.9.0.1:80"}
	b.settings.WARP = lists
	if lists.Fill == "" {
		b.settings.WARP.Fill = testpeer.FillInside
	}
	return b
}

func (b *warpBench) on(network string) { b.network.Store(&network) }

// connect connects p, and returns how that went, and how long it took.
func (b *warpBench) connect(t *testing.T, p config.Profile) (Status, time.Duration) {
	t.Helper()
	began := time.Now()
	if err := b.e.Connect(context.Background(), p, b.settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	for {
		s := b.e.Status()
		if s.State == StateConnected || s.State == StateFailed {
			return s, time.Since(began)
		}
		if time.Since(began) > 60*time.Second {
			t.Fatalf("the engine is %s\n%s", s.State, b.logged.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (b *warpBench) disconnect(t *testing.T) {
	t.Helper()
	if err := b.e.Disconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// kept are the ways that are kept for a tunnel on a network, as they are written.
func (b *warpBench) kept(t *testing.T, network string, kind places.Kind) []string {
	t.Helper()
	var all map[string]map[places.Kind]warpKept
	if raw := b.st.Kept(warpName); len(raw) > 0 {
		if err := json.Unmarshal(raw, &all); err != nil {
			t.Fatal(err)
		}
	}
	var out []string
	for _, raw := range all[network][kind].Ways {
		var b bytes.Buffer
		json.Compact(&b, raw)
		out = append(out, b.String())
	}
	return out
}

// overMASQUE is a stand-in and the options of a device it knows.
func overMASQUE(t *testing.T) (*testpeer.MASQUE, map[string]any) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)
	return peer, map[string]any{
		"private_key": base64.StdEncoding.EncodeToString(der), "addresses": []string{"10.9.0.2"}, "pins": []string{peer.Pin}, "dns": []string{"10.9.0.1"},
	}
}

// overWireGuard is the same over WireGuard.
func overWireGuard(t *testing.T) (*testpeer.WireGuard, map[string]any) {
	t.Helper()
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	return peer, map[string]any{
		"private_key": base64.StdEncoding.EncodeToString(private), "peer_public_key": base64.StdEncoding.EncodeToString(peer.Public),
		"addresses": []string{"10.9.0.2"}, "dns": []string{"10.9.0.1"},
	}
}

// warpProfile is a profile that reaches WARP over one tunnel, at endpoint.
func warpProfile(stage string, options map[string]any, endpoint netip.AddrPort, more ...any) config.Profile {
	o := map[string]any{"endpoint": endpoint.String()}
	for k, v := range options {
		o[k] = v
	}
	for i := 0; i+1 < len(more); i += 2 {
		o[more[i].(string)] = more[i+1]
	}
	raw, _ := json.Marshal(o)
	return config.Profile{Schema: config.SchemaVersion, ID: "warp", Name: "WARP", Chains: []config.Chain{{
		Exit: config.Stage{Type: stage, Options: raw}, Carrier: config.Stage{Type: carrier.DirectName},
	}}}
}

func at(all ...netip.AddrPort) places.Places {
	p := places.Places{Ports: []int{1}}
	for _, a := range all {
		p.Addresses = append(p.Addresses, a.String())
	}
	return p
}

// WARP over HTTP/2 on a network that lets connections be by the names they show,
// and stops the others after a dozen kilobytes: the first names of the list connect
// and carry no more than that, and are given up for the next, which carries. The
// next time it is tried at once, and nothing else is shown.
func TestWARPShowsANameThatPasses(t *testing.T) {
	peer, options := overMASQUE(t)
	var fates atomic.Pointer[map[string]int]
	fates.Store(&map[string]int{"passes.example.test": free})
	net := newOverTCP(t, peer.EndpointH2, func(name string) int {
		if f, ok := (*fates.Load())[name]; ok {
			return f
		}
		return 12 << 10
	})
	b := newWARPBench(t, places.Lists{Names: []string{"stopped.example.test", "also.example.test", "passes.example.test"}, HTTP2: at(net.at)})
	p := warpProfile(exit.WarpMASQUEH2Name, options, net.at)
	s, took := b.connect(t, p)
	t.Logf("connected in %v, having shown %q", took.Round(time.Millisecond), net.shown())
	if s.State != StateConnected || took > 6*time.Second {
		t.Fatalf("%s after %v: %s\n%s", s.State, took, s.Error, b.logged.String())
	}
	if last := net.shown()[len(net.shown())-1]; last != "passes.example.test" {
		t.Errorf("connected showing %q", last)
	}
	for _, said := range []string{`msg="the network stopped a way to WARP" chain=0 over="MASQUE over HTTP/2"`, `how="the name stopped.example.test"`, `msg="WARP is reached" chain=0 over="MASQUE over HTTP/2" endpoint=`, `how="the name passes.example.test"`} {
		if !strings.Contains(b.logged.String(), said) {
			t.Errorf("the log does not say %s:\n%s", said, b.logged.String())
		}
	}
	if kept := b.kept(t, "net-1", places.HTTP2); len(kept) != 1 || !strings.Contains(kept[0], `"sni":"passes.example.test"`) || !strings.Contains(kept[0], net.at.String()) {
		t.Errorf("kept %q", kept)
	}
	b.disconnect(t)

	// The next time, at once, and nothing else is shown.
	before := len(net.shown())
	if s, took := b.connect(t, p); s.State != StateConnected || took > 1500*time.Millisecond {
		t.Errorf("the second time: %s after %v", s.State, took)
	}
	if shown := net.shown()[before:]; !slices.Equal(shown, []string{"passes.example.test"}) {
		t.Errorf("the second time %q were shown", shown)
	}
	b.disconnect(t)

	// On another network nothing is known: it begins with the first name. That
	// is reset there, which says so at once.
	b.on("net-2")
	fates.Store(&map[string]int{"stopped.example.test": reset, "also.example.test": free})
	before = len(net.shown())
	if s, took := b.connect(t, p); s.State != StateConnected || took > 3*time.Second {
		t.Errorf("on another network: %s after %v", s.State, took)
	}
	if shown := net.shown()[before:]; shown[0] != "stopped.example.test" || shown[len(shown)-1] != "also.example.test" {
		t.Errorf("on another network %q were shown", shown)
	}
	b.disconnect(t)
	// And on the first one, what is known there still is.
	b.on("net-1")
	fates.Store(&map[string]int{"passes.example.test": free})
	if s, took := b.connect(t, p); s.State != StateConnected || took > 1500*time.Millisecond {
		t.Errorf("back on the first network: %s after %v", s.State, took)
	}
}

// Where the network answers nothing that shows a name it does not let through, an
// endpoint is asked with the others, and the one that is answered is taken.
func TestWARPIsAskedWithOtherNames(t *testing.T) {
	peer, options := overMASQUE(t)
	net := newOverTCP(t, peer.EndpointH2, func(name string) int {
		if name == "passes.example.test" {
			return free
		}
		return 0
	})
	b := newWARPBench(t, places.Lists{Names: []string{"stopped.example.test", "passes.example.test"}, HTTP2: at(net.at)})
	s, took := b.connect(t, warpProfile(exit.WarpMASQUEH2Name, options, net.at))
	t.Logf("connected in %v, having shown %q", took.Round(time.Millisecond), net.shown())
	if s.State != StateConnected || took > 4*time.Second {
		t.Fatalf("%s after %v: %s\n%s", s.State, took, s.Error, b.logged.String())
	}
}

// Over UDP a flow begins as a call does, which a network that stops the others
// after 16 datagrams lets be: nothing is searched for.
func TestWARPBeginsAsACall(t *testing.T) {
	quic, overQUIC := overMASQUE(t)
	wg, overWG := overWireGuard(t)
	for _, tc := range []struct {
		stage    string
		options  map[string]any
		kind     places.Kind
		endpoint string
	}{{exit.WarpMASQUEName, overQUIC, places.HTTP3, quic.Endpoint}, {exit.WarpWGName, overWG, places.WireGuard, wg.Endpoint}} {
		t.Run(tc.stage, func(t *testing.T) {
			front := newOverUDP(t, tc.endpoint, calls)
			lists := places.Lists{HTTP3: at(front), WireGuard: at(front)}
			b := newWARPBench(t, lists)
			s, took := b.connect(t, warpProfile(tc.stage, tc.options, front))
			t.Logf("connected in %v", took.Round(time.Millisecond))
			if s.State != StateConnected || took > 1500*time.Millisecond {
				t.Fatalf("%s after %v: %s\n%s", s.State, took, s.Error, b.logged.String())
			}
			if text := b.logged.String(); strings.Contains(text, "looking for another way") || !strings.Contains(text, `how="after a call's first packets (stun)"`) {
				t.Errorf("the log:\n%s", text)
			}
			b.disconnect(t)

			// A link that says itself how its flow begins is tried so first:
			// stopped after its first packets there, twice, and then as a call.
			own := newWARPBench(t, lists)
			s, took = own.connect(t, warpProfile(tc.stage, tc.options, front, "noise", map[string]any{"count": 0}))
			t.Logf("a link with no noise connected in %v", took.Round(time.Millisecond))
			if s.State != StateConnected || took > 8*time.Second {
				t.Fatalf("%s after %v: %s\n%s", s.State, took, s.Error, own.logged.String())
			}
			if kept := own.kept(t, "net-1", tc.kind); len(kept) != 1 || !strings.Contains(kept[0], `"first":"stun"`) {
				t.Errorf("kept %q", kept)
			}
		})
	}
}

// isWireGuard reports whether b is of WireGuard's own form, and isNewer whether it may be
// of its newer one.
func isWireGuard(b []byte) bool {
	return len(b) >= 32 && b[0] >= 1 && b[0] <= 4 && b[1]|b[2]|b[3] == 0
}
func isNewer(b []byte) bool { return b[0] >= 0xC0 }

// WireGuard goes in its newer form, which a filter that knows its own lets through; and in
// its own where the network stops the newer, soon enough, and at once the next time.
func TestInWhichFormWireGuardGoes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stops func(b []byte) bool
		form  string
		soon  time.Duration
	}{
		{"nothing is stopped", func([]byte) bool { return false }, `newer`, 500 * time.Millisecond},
		{"WireGuard's own form is", isWireGuard, `newer`, 500 * time.Millisecond},
		{"what begins as the newer does is", isNewer, `"WireGuard's own"`, warpPlain + time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, options := overWireGuard(t)
			w := testpeer.Between(t, peer.Endpoint, func(_ *testpeer.Flow, _ bool, b []byte) bool { return !tc.stops(b) })
			front := netip.MustParseAddrPort(w.Addr)
			b := newWARPBench(t, places.Lists{WireGuard: at(front)})
			p := warpProfile(exit.WarpWGName, options, front)
			s, took := b.connect(t, p)
			t.Logf("connected in %v", took.Round(time.Millisecond))
			text := b.logged.String()
			if s.State != StateConnected || took > tc.soon || strings.Contains(text, "looking for another way") || !strings.Contains(text, `msg="WARP is reached" chain=0 over=WireGuard endpoint=`+w.Addr+` form=`+tc.form+` how="after a call's`) {
				t.Errorf("%s after %v: %s\n%s", s.State, took, s.Error, text)
			}
			b.disconnect(t)
			if s, took := b.connect(t, p); s.State != StateConnected || took > 500*time.Millisecond {
				t.Errorf("the second time: %s after %v", s.State, took)
			}
		})
	}
}

// Over a network that stops each flow over UDP without a word after 16 datagrams, or ten
// seconds, a tunnel to WARP stays up, and what goes through it goes on.
func TestATunnelToWARPStaysUp(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stage string
		most  int
	}{
		{"WireGuard, 16 datagrams", exit.WarpWGName, 16},
		{"WireGuard, 10 seconds", exit.WarpWGName, 1 << 30},
		{"MASQUE, 10 seconds", exit.WarpMASQUEName, 1 << 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Each has a far end of its own. One that had a hundred connections from the same
			// address a moment ago keeps what is left of them for a minute, and drops, without
			// a word, every other one that another stack begins from a port of theirs.
			var endpoint string
			var options map[string]any
			if tc.stage == exit.WarpWGName {
				peer, o := overWireGuard(t)
				endpoint, options = peer.Endpoint, o
			} else {
				peer, o := overMASQUE(t)
				endpoint, options = peer.Endpoint, o
			}
			w := testpeer.Between(t, endpoint, func(f *testpeer.Flow, _ bool, _ []byte) bool {
				return f.Packets < tc.most && time.Since(f.Began) < 10*time.Second
			})
			front := netip.MustParseAddrPort(w.Addr)
			b := newWARPBench(t, places.Lists{HTTP3: at(front), WireGuard: at(front)})
			setKnobs(func() { provesSilent, provesDoubt = 2500*time.Millisecond, 1200*time.Millisecond })
			s, took := b.connect(t, warpProfile(tc.stage, options, front))
			if s.State != StateConnected {
				t.Fatalf("%s after %v: %s\n%s", s.State, took, s.Error, b.logged.String())
			}
			since, flows := b.e.Status().Since, w.Flows()
			web := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: s.SOCKS5}), DisableKeepAlives: true}}
			pages, slowest := 0, time.Duration(0)
			for began := time.Now(); time.Since(began) < 25*time.Second; time.Sleep(200 * time.Millisecond) {
				asked := time.Now()
				resp, err := web.Get("http://10.9.0.1/__down?bytes=20000")
				if err != nil {
					t.Errorf("after %v: %v\n%s", time.Since(began), err, b.logged.String())
					break
				}
				n, err := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if err != nil || n != 20000 {
					t.Errorf("after %v: %d bytes, %v\n%s", time.Since(began), n, err, b.logged.String())
				}
				pages, slowest = pages+1, max(slowest, time.Since(asked))
			}
			t.Logf("connected in %v, over %d ports; then %d pages, the slowest in %v, over %d more", took.Round(time.Millisecond), flows, pages, slowest.Round(time.Millisecond), w.Flows()-flows)
			if now := b.e.Status(); now.State != StateConnected || now.Since != since || strings.Count(b.logged.String(), "WARP is reached") != 1 {
				t.Errorf("%s since %v, and it was since %v\n%s", now.State, now.Since, since, b.logged.String())
			}
		})
	}
}

// Endpoints over MASQUE that follow a tunnel to another port once, or never: where nothing
// comes from any, another tunnel is made in its place soon, and where that was twice in a row
// an endpoint is left, as any whose tunnels are lost soon is. No port is left before it is
// stopped any more once it is seen that this ends tunnels.
func TestATunnelThatIsNotFollowed(t *testing.T) {
	peer, options := overMASQUE(t)
	for _, follows := range []int{0, 1} {
		t.Run(fmt.Sprint(follows), func(t *testing.T) {
			// Each flow lasts for 5 s. What does not begin a connection, on a port that none
			// began on, is a move of the one whose number it bears.
			endpoint := func() netip.AddrPort {
				moved := map[string]int{}
				return netip.MustParseAddrPort(testpeer.Between(t, peer.Endpoint, func(f *testpeer.Flow, up bool, b []byte) bool {
					switch {
					case !up || f.Note != nil:
					case b[0]&0xC0 == 0xC0: // a long header, which a connection begins with
						f.Note = true
					case b[0]&0xC0 == 0x40:
						moved[string(b[1:5])]++
						f.Note = moved[string(b[1:5])] <= follows
					}
					return f.Note != false && time.Since(f.Began) < 5*time.Second
				}).Addr)
			}
			fronts := []netip.AddrPort{endpoint(), endpoint(), endpoint()}
			b := newWARPBench(t, places.Lists{HTTP3: at(fronts...)})
			setKnobs(func() { provesSilent, provesDoubt = 2500*time.Millisecond, 1200*time.Millisecond })
			s, took := b.connect(t, warpProfile(exit.WarpMASQUEName, options, fronts[0]))
			if s.State != StateConnected {
				t.Fatalf("%s after %v: %s\n%s", s.State, took, s.Error, b.logged.String())
			}
			pages, silent, last := 0, time.Duration(0), time.Now()
			for began := time.Now(); time.Since(began) < 40*time.Second; time.Sleep(200 * time.Millisecond) {
				// The proxy is another once it is connected again.
				at := b.e.Status().SOCKS5
				if at == "" {
					continue
				}
				web := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: at}), DisableKeepAlives: true}}
				if resp, err := web.Get("http://10.9.0.1/__down?bytes=2000"); err == nil {
					if _, err = io.Copy(io.Discard, resp.Body); err == nil {
						pages, silent, last = pages+1, max(silent, time.Since(last)), time.Now()
					}
					resp.Body.Close()
				}
			}
			silent = max(silent, time.Since(last))
			text := b.logged.String()
			anew := strings.Count(text, "another is open in its place")
			t.Logf("%d pages, none for %v at the longest; %d tunnels were made in the place of another, %d endpoints left", pages, silent.Round(10*time.Millisecond), anew, strings.Count(text, "it rests"))
			if silent > 10*time.Second || anew < 2 {
				t.Errorf("no page for %v, and %d tunnels made in the place of another\n%s", silent, anew, text)
			}
			if stays := strings.Contains(text, "each is left only once nothing comes on it any more"); stays != (follows == 1) {
				t.Errorf("that ports are left too soon was noted: %v\n%s", stays, text)
			}
		})
	}
}

// The endpoint a chain names does not answer, or carries nothing after its first
// packets: others of the list are asked, and one that carries is taken.
func TestWARPIsReachedAtAnotherEndpoint(t *testing.T) {
	quic, overQUIC := overMASQUE(t)
	wg, overWG := overWireGuard(t)
	for _, tc := range []struct {
		stage   string
		options map[string]any
		// before puts a network before the stand-in that lets so much of
		// everything through.
		before func(t *testing.T, most int) netip.AddrPort
	}{
		{exit.WarpMASQUEName, overQUIC, func(t *testing.T, most int) netip.AddrPort {
			return newOverUDP(t, quic.Endpoint, func([]byte) int { return most })
		}},
		{exit.WarpWGName, overWG, func(t *testing.T, most int) netip.AddrPort {
			return newOverUDP(t, wg.Endpoint, func([]byte) int { return most })
		}},
		{exit.WarpMASQUEH2Name, overQUIC, func(t *testing.T, most int) netip.AddrPort {
			if most > 0 {
				most <<= 10
			}
			return newOverTCP(t, quic.EndpointH2, func(string) int { return most }).at
		}},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			for what, most := range map[string]int{"silent": 0, "stopped": 12} {
				own, dead, good := tc.before(t, most), tc.before(t, 0), tc.before(t, free)
				list := at(own, dead, good)
				b := newWARPBench(t, places.Lists{Names: []string{"a.example.test", "b.example.test"}, HTTP3: list, HTTP2: list, WireGuard: list})
				s, took := b.connect(t, warpProfile(tc.stage, tc.options, own))
				t.Logf("%s: connected in %v", what, took.Round(time.Millisecond))
				if s.State != StateConnected || took > 8*time.Second {
					t.Fatalf("%s: %s after %v: %s\n%s", what, s.State, took, s.Error, b.logged.String())
				}
				kind, _ := discover.WARPOf(warpProfile(tc.stage, tc.options, own).Chains[0])
				if kept := b.kept(t, "net-1", kind.Kind); len(kept) != 1 || !strings.Contains(kept[0], good.String()) {
					t.Errorf("%s: kept %q, want %s", what, kept, good)
				}
			}
		})
	}
}

// What the user sets is what is asked: a list of theirs takes the place of the one
// that comes with Novra, for what was kept before they did, too; and the endpoint a
// chain names comes after it, where it is not among them.
func TestTheUsersListsOfWARP(t *testing.T) {
	peer, options := overMASQUE(t)
	one := newOverTCP(t, peer.EndpointH2, func(string) int { return free })
	two := newOverTCP(t, peer.EndpointH2, func(string) int { return free })
	b := newWARPBench(t, places.Lists{Names: []string{"one.example.test"}, HTTP2: at(one.at)})
	p := warpProfile(exit.WarpMASQUEH2Name, options, one.at)
	if s, _ := b.connect(t, p); s.State != StateConnected {
		t.Fatalf("%s: %s\n%s", s.State, s.Error, b.logged.String())
	}
	b.disconnect(t)
	b.settings.WARP.Names, b.settings.WARP.HTTP2 = []string{"two.example.test"}, at(two.at)
	if s, _ := b.connect(t, p); s.State != StateConnected {
		t.Fatalf("%s: %s\n%s", s.State, s.Error, b.logged.String())
	}
	if shown := two.shown(); shown[len(shown)-1] != "two.example.test" || slices.Contains(shown, "one.example.test") {
		t.Errorf("shown %q", shown)
	}
	if kept := b.kept(t, "net-1", places.HTTP2); len(kept) != 2 || !strings.Contains(kept[0], two.at.String()) {
		t.Errorf("kept %q", kept)
	}
	now := b.e.WARPNow()
	if now.From["names"] != places.User || now.From["http2.addresses"] != places.User || now.From["http3.addresses"] != places.Builtin || !slices.Equal(now.Names, []string{"two.example.test"}) {
		t.Errorf("what holds: %+v", now)
	}
}

// An endpoint whose tunnel is lost soon after it was made, twice in a row, rests:
// WARP is reached at another meanwhile, one that carried before first.
func TestAnEndpointOfWARPRests(t *testing.T) {
	peer, options := overMASQUE(t)
	other, _ := overMASQUE(t)
	key, _ := base64.StdEncoding.DecodeString(options["private_key"].(string))
	parsed, _ := x509.ParsePKCS8PrivateKey(key)
	other.Admit(&parsed.(*ecdsa.PrivateKey).PublicKey)
	options["pins"] = []string{peer.Pin, other.Pin}
	first := netip.MustParseAddrPort(peer.EndpointH2)
	second := netip.MustParseAddrPort(other.EndpointH2)
	b := newWARPBench(t, places.Lists{Names: []string{"a.example.test"}, HTTP2: at(first, second)})
	b.e.recheckAfter = 50 * time.Millisecond
	p := warpProfile(exit.WarpMASQUEH2Name, options, first)
	if s, _ := b.connect(t, p); s.State != StateConnected {
		t.Fatalf("%s: %s\n%s", s.State, s.Error, b.logged.String())
	}
	if peer.OpenH2() != 1 || other.OpenH2() != 0 {
		t.Fatalf("%d and %d tunnels", peer.OpenH2(), other.OpenH2())
	}
	peer.DropConnections()
	awaitThat(t, 10*time.Second, "no tunnel was opened again", func() bool { return peer.Tunnels() == 2 && peer.OpenH2() == 1 })
	peer.DropConnections()
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(b.logged.String())
		}
	})
	awaitThat(t, 15*time.Second, "WARP was not reached at the other endpoint", func() bool {
		return other.OpenH2() == 1 && b.e.Status().State == StateConnected
	})
	if peer.OpenH2() != 0 || !b.e.warpResting("net-1", places.HTTP2, first) || b.e.warpResting("net-1", places.HTTP2, second) {
		t.Errorf("%d tunnels to the one that rests\n%s", peer.OpenH2(), b.logged.String())
	}
	if !strings.Contains(b.logged.String(), "an endpoint of WARP's loses its tunnels soon after they are made: it rests") {
		t.Errorf("the log does not say so:\n%s", b.logged.String())
	}
	kept := b.kept(t, "net-1", places.HTTP2)
	if len(kept) != 2 || !strings.Contains(kept[0], second.String()) || !strings.Contains(kept[1], first.String()) {
		t.Errorf("kept %q", kept)
	}
}

// How often in a row, and how soon, a tunnel has to be lost for its endpoint to
// rest, and how many ways are kept.
func TestWhatIsKeptOfWARP(t *testing.T) {
	b := newWARPBench(t, places.Lists{})
	one, two := netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("192.0.2.2:443")
	lost := func(at netip.AddrPort, lived time.Duration) bool {
		return b.e.warpLost("net-1", places.HTTP2, at, lived)
	}
	if lost(one, time.Minute) || lost(two, time.Minute) || lost(one, time.Hour) || lost(one, time.Minute) {
		t.Error("an endpoint rests that lost one tunnel soon, or not two in a row")
	}
	if !lost(one, time.Minute) || !b.e.warpResting("net-1", places.HTTP2, one) || b.e.warpResting("net-2", places.HTTP2, one) || b.e.warpResting("net-1", places.HTTP3, one) || b.e.warpResting("net-1", places.HTTP2, two) {
		t.Error("two lost soon in a row: it does not rest, or more than it does")
	}
	if b.e.warpTired("net-1", places.HTTP2) || !lost(two, time.Minute) && !lost(two, time.Minute) || !b.e.warpTired("net-1", places.HTTP2) || b.e.warpTired("net-1", places.HTTP3) || b.e.warpTired("net-2", places.HTTP2) {
		t.Error("the tunnel is left with one endpoint of it resting, or not with two")
	}

	_, options := overMASQUE(t)
	w, err := discover.WARPOf(warpProfile(exit.WarpMASQUEH2Name, options, one).Chains[0])
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 * warpKeeps {
		b.e.warpWorked("net-1", w, discover.Way{Endpoint: netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 443), Hello: discover.Hello{Name: "a.example.test"}})
	}
	kept := b.kept(t, "net-1", places.HTTP2)
	if len(kept) != warpKeeps || !strings.Contains(kept[0], "198.51.100.15:443") || !strings.Contains(kept[7], "198.51.100.8:443") {
		t.Errorf("kept %q", kept)
	}
	// A beginning that was stopped comes last.
	b.e.warpStopped("net-1", places.HTTP2, discover.Hello{Name: "a.example.test"})
	now := places.On(places.Lists{Names: []string{"a.example.test", "b.example.test"}})
	if _, hellos := b.e.warpKnown("net-1", w, now); hellos[0].Name != "b.example.test" || hellos[len(hellos)-1].Name != "a.example.test" {
		t.Errorf("in the order %v", hellos)
	}
	if _, hellos := b.e.warpKnown("net-2", w, now); hellos[0].Name != "a.example.test" {
		t.Errorf("on another network in the order %v", hellos)
	}
	// A network without a name is not kept.
	b.e.warpWorked("", w, discover.Way{Endpoint: one})
	if strings.Contains(string(b.st.Kept(warpName)), one.String()) {
		t.Errorf("kept for no network: %s", b.st.Kept(warpName))
	}
}

// reassembling is a censor before addr that puts together the first records of a
// connection, as many as records, and stops it if they name one of names, or if it
// asks for another name than own.
func reassembling(t *testing.T, addr, own string, records int, names ...string) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				// The records, read until a whole ClientHello is in.
				var seen, hello, first []byte
				buf := make([]byte, 4096)
				c.SetReadDeadline(time.Now().Add(5 * time.Second))
				for {
					n, err := c.Read(buf)
					seen = append(seen, buf[:n]...)
					hello, first = hello[:0], first[:0]
					count := 0
					for p := seen; len(p) >= 5 && p[0] == 0x16; count++ {
						size := int(binary.BigEndian.Uint16(p[3:5]))
						if len(p) < 5+size {
							break
						}
						hello = append(hello, p[5:5+size]...)
						if count < records {
							first = append(first, p[5:5+size]...)
						}
						p = p[5+size:]
					}
					if len(hello) >= 4 && len(hello) >= 4+(int(hello[1])<<16|int(hello[2])<<8|int(hello[3])) || err != nil {
						break
					}
				}
				c.SetReadDeadline(time.Time{})
				if !bytes.Contains(hello, []byte(own)) || slices.ContainsFunc(append(names, own), func(n string) bool { return bytes.Contains(first, []byte(n)) }) {
					io.Copy(io.Discard, c)
					return
				}
				up, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer up.Close()
				up.Write(seen)
				go io.Copy(up, c)
				io.Copy(c, up)
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

// WARP over HTTP/2 behind a censor that puts together only the first few records of
// a ClientHello and lets no name through but the one WARP's own client asks for, and
// that only where it does not read it: only the ClientHello in tiny pieces, as far as
// the name, gets through, and the search finds it.
func TestWARPInTinyPieces(t *testing.T) {
	peer, options := overMASQUE(t)
	front := reassembling(t, peer.EndpointH2, masque.ServerName, 12)
	b := newWARPBench(t, places.Lists{Names: []string{"a.example.test"}, HTTP2: at(front)})
	s, took := b.connect(t, warpProfile(exit.WarpMASQUEH2Name, options, front))
	t.Logf("connected in %v", took.Round(time.Millisecond))
	if s.State != StateConnected {
		t.Fatalf("%s: %s\n%s", s.State, s.Error, b.logged.String())
	}
	if want := `how="in tiny pieces"`; !strings.Contains(b.logged.String(), want) {
		t.Errorf("the log does not say %q:\n%s", want, b.logged.String())
	}
}

// Where nothing answers, that is said, and the chain is given up once everything was
// asked. Asked to connect again, the engine asks again; but round after round of one
// connection it does not, for a while: the chain is given up as soon as the endpoint
// it names does not answer.
func TestWhereWARPDoesNotAnswer(t *testing.T) {
	_, options := overMASQUE(t)
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	nowhere := silent.LocalAddr().(*net.UDPAddr).AddrPort()
	b := newWARPBench(t, places.Lists{HTTP3: at(nowhere)})
	p := warpProfile(exit.WarpMASQUEName, options, nowhere)
	const nothing, asking, resting = "no WARP endpoint answered, in any way tried", "looking for another way", "not looking again yet"
	for attempt := 1; attempt <= 2; attempt++ {
		s, took := b.connect(t, p)
		if s.State != StateFailed || !strings.Contains(s.Error, "no WARP endpoint answers over MASQUE over HTTP/3") {
			t.Errorf("attempt %d: %s after %v: %s", attempt, s.State, took, s.Error)
		}
		if text := b.logged.String(); strings.Count(text, nothing) != attempt || strings.Count(text, asking) != attempt || strings.Contains(text, resting) {
			t.Errorf("attempt %d: the log says\n%s", attempt, text)
		}
		b.disconnect(t)
	}
	if err := b.e.Connect(context.Background(), p, b.settings, ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	awaitThat(t, 40*time.Second, "the rounds after the first asked again", func() bool { return strings.Count(b.logged.String(), resting) >= 2 })
	b.disconnect(t)
	if n := strings.Count(b.logged.String(), asking); n != 3 {
		t.Errorf("asked %d times in all:\n%s", n, b.logged.String())
	}
}

// A profile over both HTTP/3 and HTTP/2 where nothing answers over UDP: the way over
// TCP is looked for at the same time, and taken before all that can be asked over
// UDP has been.
func TestTheNextTunnelToWARPIsNotWaitedFor(t *testing.T) {
	peer, options := overMASQUE(t)
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	nowhere := silent.LocalAddr().(*net.UDPAddr).AddrPort()
	over := newOverTCP(t, peer.EndpointH2, func(name string) int {
		if name == "passes.example.test" {
			return free
		}
		return 0
	})
	lists := places.Lists{Names: []string{"stopped.example.test", "passes.example.test"}, HTTP2: at(over.at)}
	lists.HTTP3.Addresses = []string{"127.0.0.1"}
	for port := range 100 {
		lists.HTTP3.Ports = append(lists.HTTP3.Ports, 1+port)
	}
	lists.HTTP3.Addresses = append(lists.HTTP3.Addresses, nowhere.String())
	b := newWARPBench(t, lists)
	p := warpProfile(exit.WarpMASQUEName, options, nowhere)
	p.Chains = append(p.Chains, warpProfile(exit.WarpMASQUEH2Name, options, over.at).Chains...)
	s, took := b.connect(t, p)
	t.Logf("connected in %v", took.Round(time.Millisecond))
	if s.State != StateConnected || s.Chain != "warp-masque-h2 > direct" || took > warpHead+warpAlone+2*time.Second {
		t.Fatalf("%s over %s after %v: %s\n%s", s.State, s.Chain, took, s.Error, b.logged.String())
	}
	b.disconnect(t)
	// The next time that way is the first.
	if s, took := b.connect(t, p); s.State != StateConnected || took > time.Second {
		t.Errorf("the second time: %s over %s after %v", s.State, s.Chain, took)
	}
}
