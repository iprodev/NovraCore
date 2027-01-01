// SPDX-License-Identifier: AGPL-3.0-or-later

// Package e2e runs a Novra client and server against each other over a
// lossy, delayed network made of real loopback sockets, and over TCP.
package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
	"github.com/iprodev/novracore/server"
)

const zone = "t.example.com"

// impairedPath forwards UDP between clients and target like a resolver
// would, with one upstream socket per client address, dropping and delaying
// datagrams in both directions.
type impairedPath struct {
	front  *net.UDPConn
	target *net.UDPAddr
	loss   float64
	delay  time.Duration

	mu    sync.Mutex
	backs map[string]*net.UDPConn
	rng   *rand.Rand
}

func newImpairedPath(t *testing.T, target *net.UDPAddr, loss float64, delay time.Duration) *net.UDPAddr {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := &impairedPath{
		front: front, target: target, loss: loss, delay: delay,
		backs: make(map[string]*net.UDPConn), rng: rand.New(rand.NewPCG(1, 2)),
	}
	go p.serve()
	t.Cleanup(func() {
		front.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, b := range p.backs {
			b.Close()
		}
	})
	return front.LocalAddr().(*net.UDPAddr)
}

func (p *impairedPath) serve() {
	buf := make([]byte, 4096)
	for {
		n, client, err := p.front.ReadFrom(buf)
		if err != nil {
			return
		}
		back := p.backFor(client)
		if back != nil {
			p.send(back, buf[:n], p.target)
		}
	}
}

// backFor returns the upstream socket of a client, creating it and its
// return path on first use.
func (p *impairedPath) backFor(client net.Addr) *net.UDPConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if b, ok := p.backs[client.String()]; ok {
		return b
	}
	b, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil
	}
	p.backs[client.String()] = b
	go func() {
		buf := make([]byte, 4096)
		for {
			n, _, err := b.ReadFrom(buf)
			if err != nil {
				return
			}
			p.send(p.front, buf[:n], client)
		}
	}()
	return b
}

func (p *impairedPath) send(out *net.UDPConn, msg []byte, to net.Addr) {
	p.mu.Lock()
	drop := p.rng.Float64() < p.loss
	p.mu.Unlock()
	if drop {
		return
	}
	msg = append([]byte(nil), msg...)
	time.AfterFunc(p.delay, func() { out.WriteTo(msg, to) })
}

// directDialer dials TCP straight from the server host.
type directDialer struct{}

func (directDialer) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", dst.String())
}

func TestEndToEnd(t *testing.T) {
	body := make([]byte, 256<<10)
	rand.NewChaCha8([32]byte{3, 4}).Read(body)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/small" {
			w.Write(body[:smallBody])
			return
		}
		w.Write(body)
	}))
	defer origin.Close()
	terse := startTerseOrigin(t)

	// Which resolvers the client is given.
	const (
		lossyUDP    = iota // one, over 5 % loss and 30 ms delay
		withDeadUDP        // the same, and one that never answers
		overTCP            // the server's own TCP side
		mixed              // the lossy one and the TCP one together
	)
	cases := []struct {
		name      string
		mode      string
		exit      string
		resolvers int
		// carrier and wire hold further options for those stages.
		carrier map[string]any
		wire    map[string]any
	}{
		// Novra's own format, the server relays.
		{"native relay", server.ModeRelay, "relay", lossyUDP, nil, nil},
		// The server pipes every stream to a SOCKS5 proxy, and the
		// client speaks SOCKS5 through the tunnel.
		{"pipe to socks5", server.ModePipe, "socks5", lossyUDP, nil, nil},
		// One of the two resolvers never answers; the pool sets it aside.
		{"native relay with a dead resolver", server.ModeRelay, "relay", withDeadUDP, nil, nil},
		// Every query on a few TCP connections.
		{"native relay over TCP", server.ModeRelay, "relay", overTCP, nil, nil},
		{"pipe to socks5 over TCP", server.ModePipe, "socks5", overTCP, nil, nil},
		// Resolvers of both kinds share the work.
		{"native relay over UDP and TCP", server.ModeRelay, "relay", mixed, nil, nil},
		// Cover lookups mixed in, and no resolver sent more than 150
		// queries a second.
		{"native relay with cover traffic and a rate limit", server.ModeRelay, "relay", lossyUDP,
			map[string]any{"rate_limit": 150, "cover": map[string]any{"every_ms": 50}}, nil},
		// Short, irregular query names; the server is not told.
		{"native relay in stealth", server.ModeRelay, "relay", lossyUDP, nil, map[string]any{"stealth": true}},
		{"pipe to socks5 in stealth", server.ModePipe, "socks5", overTCP, nil, map[string]any{"stealth": true}},
		// Each service at the budget of its own (8 queries a second at
		// first): less is fetched, in the time a test has.
		{"native relay at the services' own budget", server.ModeRelay, "relay", lossyUDP, map[string]any{}, nil},
		// Answers as IPv6 addresses instead of text.
		{"native relay, answers in AAAA", server.ModeRelay, "relay", lossyUDP, nil, map[string]any{"record": "aaaa"}},
		{"pipe to socks5, AAAA and stealth", server.ModePipe, "socks5", overTCP, nil,
			map[string]any{"record": "aaaa", "stealth": true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()

			upstream := ""
			if tc.mode == server.ModePipe {
				upstream = startSOCKS5(t, ctx)
			}
			udp, tcp, pub := startServer(t, ctx, tc.mode, upstream)
			lossy := newImpairedPath(t, udp, 0.05, 30*time.Millisecond).String()
			var resolvers []string
			switch tc.resolvers {
			case lossyUDP:
				resolvers = []string{lossy}
			case withDeadUDP:
				resolvers = []string{silentResolver(t), lossy}
			case overTCP:
				resolvers = []string{"tcp://" + tcp.String()}
			case mixed:
				resolvers = []string{lossy, "tcp://" + tcp.String()}
			}

			// Go through a share link, as a real client would.
			p, err := server.ClientProfile(server.LinkOptions{
				Zone: zone, PublicKey: pub, Exit: tc.exit,
				Resolvers: resolvers,
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.carrier != nil {
				p.Chains[0].Carrier = withOptions(t, p.Chains[0].Carrier, tc.carrier)
			} else {
				p = atTestRate(t, p)
			}
			if tc.wire != nil {
				wire := withOptions(t, *p.Chains[0].Wire, tc.wire)
				p.Chains[0].Wire = &wire
			}
			link, err := config.EncodeLink(p)
			if err != nil {
				t.Fatal(err)
			}
			p, err = config.DecodeLink(link)
			if err != nil {
				t.Fatal(err)
			}

			ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, p.Chains[0])
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			defer ch.Close()
			dialer, _ := ch.Dialer()
			proxy := startSOCKS5WithDialer(t, ctx, dialer)

			start := time.Now()
			url, want := origin.URL, body
			ownBudget := tc.carrier != nil && len(tc.carrier) == 0
			if ownBudget {
				url, want = origin.URL+"/small", body[:smallBody]
			}
			got := fetchThroughSOCKS5(t, ctx, proxy, url)
			if sha256.Sum256(got) != sha256.Sum256(want) {
				t.Fatalf("body differs: got %d bytes, want %d", len(got), len(want))
			}
			t.Logf("%d KiB in %v", len(got)>>10, time.Since(start).Round(time.Millisecond))

			// A program that sends its request and says at once that
			// it has no more to send gets its answer.
			if got := askAndFinish(t, ctx, proxy, terse); got != "answer" {
				t.Fatalf("after finishing its request the client got %q", got)
			}
			// Through the relay, each end is passed on as it is. A
			// SOCKS5 proxy behind the tunnel has no way to.
			// (Not at the services' own budget, which would have it
			// wait for most of the test's time.)
			if tc.exit == "relay" && !ownBudget {
				endsGoThrough(t, ctx, proxy)
			}
		})
	}
}

// smallBody is what is fetched where the services' own budgets hold the
// tunnel back.
const smallBody = 24 << 10

// testRate is the queries a second a test's DNS carriers may send each
// service: what most tests look at is the tunnel, not the budget each
// service is given (which internal/carrier tests), and that budget would
// have them wait.
const testRate = 500

// atTestRate gives the DNS carriers of a profile testRate.
func atTestRate(t *testing.T, p config.Profile) config.Profile {
	t.Helper()
	for i, c := range p.Chains {
		if c.Carrier.Type == "dns" {
			p.Chains[i].Carrier = withOptions(t, c.Carrier, map[string]any{"rate_limit": testRate})
		}
	}
	return p
}

// linkAtTestRate is a link with its DNS carriers at testRate.
func linkAtTestRate(t *testing.T, link string) string {
	t.Helper()
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	out, err := config.EncodeLink(atTestRate(t, p))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// startTerseOrigin runs a server that reads a request up to its empty
// line, answers "answer" a moment later and ends the connection.
func startTerseOrigin(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(30 * time.Second))
				var request []byte
				buf := make([]byte, 512)
				for !bytes.HasSuffix(request, []byte("\r\n\r\n")) {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					request = append(request, buf[:n]...)
				}
				// Long enough for the end of the client's sending
				// to have gone as far as it goes.
				time.Sleep(200 * time.Millisecond)
				conn.Write([]byte("answer"))
			}()
		}
	}()
	return ln.Addr().String()
}

// askAndFinish sends a request to origin through the SOCKS5 proxy, ends
// its side of the connection at once, and returns what comes back.
func askAndFinish(t *testing.T, ctx context.Context, proxy, origin string) string {
	t.Helper()
	dst, err := transport.ParseAddress(origin)
	if err != nil {
		t.Fatal(err)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := socks5.Connect(conn, dst); err != nil {
		t.Fatalf("CONNECT through the tunnel: %v", err)
	}
	if _, err := conn.Write([]byte("GET / HTTP/1.0\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("reading the answer after %q: %v", got, err)
	}
	return string(got)
}

// withOptions returns stage with further options set.
func withOptions(t *testing.T, stage config.Stage, extra map[string]any) config.Stage {
	t.Helper()
	fields := map[string]any{}
	if err := json.Unmarshal(stage.Options, &fields); err != nil {
		t.Fatal(err)
	}
	for k, v := range extra {
		fields[k] = v
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return config.Stage{Type: stage.Type, Options: raw}
}

// silentResolver returns the address of a UDP socket that never answers.
func silentResolver(t *testing.T) string {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.LocalAddr().String()
}

// refusingResolver answers every query, and refuses it.
func refusingResolver(t *testing.T) string {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n > 3 {
				b[2], b[3] = b[2]|0x80, b[3]&0xf0|5
				c.WriteToUDP(b[:n], from)
			}
		}
	}()
	return c.LocalAddr().String()
}

// startServer runs a server on UDP and TCP and returns both addresses and
// its public key.
func startServer(t *testing.T, ctx context.Context, mode, upstream string) (*net.UDPAddr, *net.TCPAddr, []byte) {
	t.Helper()
	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(sctx, server.Config{
			Zone: zone, PrivateKey: priv, Mode: mode, Upstream: upstream,
			Policy: relay.Policy{AllowPrivate: true}, // the test origin is on loopback
		}, conn, ln)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("server: %v", err)
		}
	})
	return conn.LocalAddr().(*net.UDPAddr), ln.Addr().(*net.TCPAddr), pub
}

func startSOCKS5(t *testing.T, ctx context.Context) string {
	return startSOCKS5WithDialer(t, ctx, directDialer{})
}

func startSOCKS5WithDialer(t *testing.T, ctx context.Context, d transport.StreamDialer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { (&socks5.Server{Dialer: d}).Serve(sctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String()
}

func fetchThroughSOCKS5(t *testing.T, ctx context.Context, proxy, url string) []byte {
	t.Helper()
	body, err := askThroughSOCKS5(ctx, proxy, url)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// askThroughSOCKS5 is fetchThroughSOCKS5 where none may come.
func askThroughSOCKS5(ctx context.Context, proxy, url string) ([]byte, error) {
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			dst, err := transport.ParseAddress(addr)
			if err != nil {
				return nil, err
			}
			var d net.Dialer
			conn, err := d.DialContext(ctx, "tcp", proxy)
			if err != nil {
				return nil, err
			}
			if err := socks5.Connect(conn, dst); err != nil {
				conn.Close()
				return nil, err
			}
			return conn, nil
		},
	}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET through the tunnel: %w", err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, resp.Body); err != nil {
		return nil, fmt.Errorf("reading body after %d bytes: %w", buf.Len(), err)
	}
	return buf.Bytes(), nil
}

// TestDatagramsEndToEnd sends UDP through the tunnel: over the relay exit a
// chain dials datagram sockets, and the server exchanges the datagrams with
// the destination.
func TestDatagramsEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			echo.WriteTo(bytes.ToUpper(buf[:n]), from)
		}
	}()

	build := func(mode, exit, upstream string) *chain.Chain {
		udp, _, pub := startServer(t, ctx, mode, upstream)
		lossy := newImpairedPath(t, udp, 0.05, 30*time.Millisecond).String()
		p, err := server.ClientProfile(server.LinkOptions{
			Zone: zone, PublicKey: pub, Exit: exit, Resolvers: []string{lossy},
		})
		if err != nil {
			t.Fatal(err)
		}
		p = atTestRate(t, p)
		ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, p.Chains[0])
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		t.Cleanup(func() { ch.Close() })
		return ch
	}

	ch := build(server.ModeRelay, "relay", "")
	packets, ok := ch.PacketDialer()
	if !ok {
		t.Fatal("a chain ending in the relay exit carries no datagrams")
	}
	conn, err := packets.DialPacket(ctx, transport.AddressFromAddrPort(echo.LocalAddr().(*net.UDPAddr).AddrPort()))
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	start := time.Now()
	buf := make([]byte, 4096)
	for i := 0; i < 20; i++ {
		msg := bytes.Repeat([]byte{'a' + byte(i)}, 1+i*60)
		if _, err := conn.WriteTo(msg, nil); err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		n, _, err := conn.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], bytes.ToUpper(msg)) {
			t.Fatalf("echo of datagram %d: %d bytes, %v", i, n, err)
		}
	}
	t.Logf("20 datagrams there and back in %v", time.Since(start).Round(time.Millisecond))

	// The SOCKS5 exit, whose far end is some SOCKS5 proxy, carries none.
	if _, ok := build(server.ModePipe, "socks5", startSOCKS5(t, ctx)).PacketDialer(); ok {
		t.Error("a chain ending in the socks5 exit claims to carry datagrams")
	}
}

// TestWireGuardThroughTheTunnel runs a WireGuard tunnel whose packets
// travel as datagrams through the relay, over a DNS tunnel on a lossy path:
// the way WARP is reached when only DNS gets out. The Novra server sees
// nothing but WireGuard to the peer.
func TestWireGuardThroughTheTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	private, public := testpeer.WireGuardKeys(t)
	reserved := [3]byte{7, 8, 9}
	peer := testpeer.StartWireGuard(t, public, reserved)

	udp, _, pub := startServer(t, ctx, server.ModeRelay, "")
	lossy := newImpairedPath(t, udp, 0.05, 30*time.Millisecond).String()
	p, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: pub, Resolvers: []string{lossy}})
	if err != nil {
		t.Fatal(err)
	}
	p = atTestRate(t, p)
	// The WireGuard exit goes on top, via the relay exit the link has.
	c := p.Chains[0]
	wg, err := json.Marshal(map[string]any{
		"private_key":     base64.StdEncoding.EncodeToString(private),
		"peer_public_key": base64.StdEncoding.EncodeToString(peer.Public),
		"endpoint":        peer.Endpoint,
		"addresses":       []string{"10.9.0.2"},
		"reserved":        []int{7, 8, 9},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Via = []config.Stage{c.Exit}
	c.Exit = config.Stage{Type: "warp-wg", Options: wg}
	p.Chains[0] = c
	link, err := config.EncodeLink(p)
	if err != nil {
		t.Fatal(err)
	}
	if p, err = config.DecodeLink(link); err != nil {
		t.Fatal(err)
	}

	ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, p.Chains[0])
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer ch.Close()
	if got := ch.String(); got != "warp-wg > relay > noise-kcp > dns > dns" {
		t.Errorf("chain %q", got)
	}
	dialer, _ := ch.Dialer()
	proxy := startSOCKS5WithDialer(t, ctx, dialer)

	start := time.Now()
	got := fetchThroughSOCKS5(t, ctx, proxy, "http://10.9.0.1/")
	if string(got) != testpeer.Body {
		t.Fatalf("body differs: got %d bytes, want %d", len(got), len(testpeer.Body))
	}
	t.Logf("%d KiB through WireGuard over DNS in %v", len(got)>>10, time.Since(start).Round(time.Millisecond))
	if n := peer.WrongReserved(); n != 0 {
		t.Errorf("%d messages reached the peer without the reserved bytes", n)
	}
}

// TestMASQUEThroughTheTunnel is the same with WARP's other protocol: QUIC to
// the endpoint as datagrams through the relay, on a lossy DNS path.
func TestMASQUEThroughTheTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	peer := testpeer.StartMASQUE(t, &key.PublicKey)

	udp, _, pub := startServer(t, ctx, server.ModeRelay, "")
	lossy := newImpairedPath(t, udp, 0.05, 30*time.Millisecond).String()
	p, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: pub, Resolvers: []string{lossy}})
	if err != nil {
		t.Fatal(err)
	}
	p = atTestRate(t, p)
	c := p.Chains[0]
	options, err := json.Marshal(map[string]any{
		"private_key": base64.StdEncoding.EncodeToString(private),
		"endpoint":    peer.Endpoint,
		"addresses":   []string{"10.9.0.2"},
		"pins":        []string{peer.Pin},
		"dns":         []string{"10.9.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Via = []config.Stage{c.Exit}
	c.Exit = config.Stage{Type: "warp-masque", Options: options}
	p.Chains[0] = c
	link, err := config.EncodeLink(p)
	if err != nil {
		t.Fatal(err)
	}
	if p, err = config.DecodeLink(link); err != nil {
		t.Fatal(err)
	}

	ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, p.Chains[0])
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer ch.Close()
	if got := ch.String(); got != "warp-masque > relay > noise-kcp > dns > dns" {
		t.Errorf("chain %q", got)
	}
	dialer, _ := ch.Dialer()
	proxy := startSOCKS5WithDialer(t, ctx, dialer)

	start := time.Now()
	got := fetchThroughSOCKS5(t, ctx, proxy, "http://10.9.0.1/")
	if string(got) != testpeer.Body {
		t.Fatalf("body differs: got %d bytes, want %d", len(got), len(testpeer.Body))
	}
	t.Logf("%d KiB through MASQUE over DNS in %v", len(got)>>10, time.Since(start).Round(time.Millisecond))
	if wrong := peer.Wrong(); len(wrong) != 0 {
		t.Errorf("the endpoint objected: %v", wrong)
	}
}

// TestMASQUEOverHTTP2ThroughTheTunnel is the tunnel on a stream: TLS and
// HTTP/2 to the endpoint through the relay, where the other two exits need
// datagrams. Any link that ends in a stream can carry it.
func TestMASQUEOverHTTP2ThroughTheTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	peer := testpeer.StartMASQUE(t, &key.PublicKey)

	udp, _, pub := startServer(t, ctx, server.ModeRelay, "")
	lossy := newImpairedPath(t, udp, 0.05, 30*time.Millisecond).String()
	p, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: pub, Resolvers: []string{lossy}})
	if err != nil {
		t.Fatal(err)
	}
	p = atTestRate(t, p)
	c := p.Chains[0]
	options, err := json.Marshal(map[string]any{
		"private_key": base64.StdEncoding.EncodeToString(private),
		"endpoint":    peer.EndpointH2,
		"addresses":   []string{"10.9.0.2"},
		"pins":        []string{peer.Pin},
		"dns":         []string{"10.9.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Via = []config.Stage{c.Exit}
	c.Exit = config.Stage{Type: "warp-masque-h2", Options: options}
	p.Chains[0] = c
	link, err := config.EncodeLink(p)
	if err != nil {
		t.Fatal(err)
	}
	if p, err = config.DecodeLink(link); err != nil {
		t.Fatal(err)
	}

	ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, p.Chains[0])
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer ch.Close()
	if got := ch.String(); got != "warp-masque-h2 > relay > noise-kcp > dns > dns" {
		t.Errorf("chain %q", got)
	}
	dialer, _ := ch.Dialer()
	proxy := startSOCKS5WithDialer(t, ctx, dialer)

	start := time.Now()
	got := fetchThroughSOCKS5(t, ctx, proxy, "http://10.9.0.1/")
	if string(got) != testpeer.Body {
		t.Fatalf("body differs: got %d bytes, want %d", len(got), len(testpeer.Body))
	}
	t.Logf("%d KiB through MASQUE over HTTP/2 over DNS in %v", len(got)>>10, time.Since(start).Round(time.Millisecond))
	if wrong := peer.Wrong(); len(wrong) != 0 {
		t.Errorf("the endpoint objected: %v", wrong)
	}
}

// TestOneDeviceThroughTheTunnel has one WARP device serve both exits where
// only DNS gets out: the API that moves the device between its two keys is
// reached through the tunnel too, like the endpoints.
func TestOneDeviceThroughTheTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// A device, registered and left on MASQUE.
	w := testpeer.StartWARP(t)
	api := &warp.Client{BaseURL: w.API}
	d, err := api.Register(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m, err := api.EnrollMASQUE(ctx, d.ID, d.Token, nil)
	if err != nil {
		t.Fatal(err)
	}
	device := map[string]any{"id": d.ID, "token": d.Token, "api": w.API}
	exits := map[string]map[string]any{
		"warp-wg": {
			"private_key":     base64.StdEncoding.EncodeToString(d.PrivateKey),
			"peer_public_key": base64.StdEncoding.EncodeToString(d.PeerPublicKey),
			"endpoint":        d.Endpoint.String(),
			"addresses":       []string{"10.9.0.2"},
			"reserved":        []int{int(d.Reserved[0]), int(d.Reserved[1]), int(d.Reserved[2])},
			"device":          device,
		},
		"warp-masque": {
			"private_key": base64.StdEncoding.EncodeToString(m.PrivateKey),
			"endpoint":    m.Endpoint.String(),
			"addresses":   []string{"10.9.0.2"},
			"pins":        []string{w.MASQUE.Pin},
			"device":      device,
		},
	}

	udp, _, pub := startServer(t, ctx, server.ModeRelay, "")
	lossy := newImpairedPath(t, udp, 0.05, 30*time.Millisecond).String()
	p, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: pub, Resolvers: []string{lossy}})
	if err != nil {
		t.Fatal(err)
	}
	p = atTestRate(t, p)

	// WireGuard first, with the device on MASQUE; then MASQUE, with the
	// device where WireGuard has just put it.
	for i, name := range []string{"warp-wg", "warp-masque"} {
		options, err := json.Marshal(exits[name])
		if err != nil {
			t.Fatal(err)
		}
		c := p.Chains[0]
		c.Via = []config.Stage{c.Exit}
		c.Exit = config.Stage{Type: name, Options: options}
		start := time.Now()
		ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, c)
		if err != nil {
			t.Fatalf("%s: Build: %v", name, err)
		}
		if got := ch.String(); got != name+" > relay > noise-kcp > dns > dns" {
			t.Errorf("chain %q", got)
		}
		dialer, _ := ch.Dialer()
		proxy := startSOCKS5WithDialer(t, ctx, dialer)
		got := fetchThroughSOCKS5(t, ctx, proxy, "http://10.9.0.1/")
		ch.Close()
		if string(got) != testpeer.Body {
			t.Fatalf("%s: body differs: got %d bytes, want %d", name, len(got), len(testpeer.Body))
		}
		t.Logf("%s over DNS, device moved through the tunnel, page fetched: %v", name, time.Since(start).Round(time.Millisecond))
		if want := []string{"wireguard", "masque"}[i]; w.Tunnel() != want {
			t.Errorf("after %s the device is on %s", name, w.Tunnel())
		}
	}
	// Registration and the first enrolment came straight; what moved the
	// device came through the tunnel.
	if got := w.Requests(); len(got) != 6 || got[3] != "get" || got[4] != "wireguard" || got[5] != "masque" {
		t.Errorf("the API was asked %v", got)
	}
}
