// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"golang.org/x/sys/unix"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
)

// onWire is what a connection sent and had so far, as the kernel counts it: all of its
// packets, those with data among them, and the bytes in these.
type onWire struct{ up, down, dataUp, dataDown, bytesUp, bytesDown int }

func (w onWire) String() string {
	return fmt.Sprintf("%d packets up (%d with data, %d bytes), %d down (%d, %d)", w.up, w.dataUp, w.bytesUp, w.down, w.dataDown, w.bytesDown)
}

func wireOf(t *testing.T, conn *net.TCPConn) (w onWire) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	raw.Control(func(fd uintptr) {
		i, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			t.Error(err)
			return
		}
		w = onWire{int(i.Segs_out), int(i.Segs_in), int(i.Data_segs_out), int(i.Data_segs_in), int(max(i.Bytes_sent, i.Bytes_acked)), int(i.Bytes_received)}
	})
	return w
}

// What Cloudflare itself does with what makes a connection cheap to make: whether it goes on
// with an earlier session by a ticket, of its own address and of another, and by one that was
// said before; how many packets its answer is then; and whether a cookie of the size of a
// session's first message comes to the server as it was. For the name of a quick tunnel
// (NOVRA_CLOUDFLARED), and, but for the cookie, for each in NOVRA_ECH_HOSTS. It prints
// neither names nor addresses.
func TestLiveTickets(t *testing.T) {
	program := os.Getenv("NOVRA_CLOUDFLARED")
	if program == "" {
		t.Skip("NOVRA_CLOUDFLARED names no program")
	}
	mux := http.NewServeMux()
	mux.Handle("/chat", websocket.Handler(func(ws *websocket.Conn) {
		ws.PayloadType = websocket.BinaryFrame
		c, err := ws.Request().Cookie("sid")
		if err != nil {
			return
		}
		io.WriteString(ws, c.Value)
		io.Copy(io.Discard, ws)
	}))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	host := throughQuickTunnel(t, program, ln.Addr().(*net.TCPAddr).Port)
	names := append([]string{host}, strings.Fields(os.Getenv("NOVRA_ECH_HOSTS"))...)
	say := hidden(names)
	for i, name := range names {
		at, err := addressesOf(name)
		if err != nil || len(at) == 0 {
			t.Error(say("name %d: %v", i+1, err))
			continue
		}
		for _, f := range []carrier.Fingerprint{carrier.FingerprintChrome, carrier.FingerprintFirefox, carrier.FingerprintSafari} {
			t.Run(fmt.Sprintf("name %d as %s", i+1, f), func(t *testing.T) { liveTickets(t, name, at, f, i == 0, say) })
		}
	}
}

// addressesOf are the IPv4 addresses of name, whose record may be a moment old: the servers
// of its zone are asked for it, for a while, as a resolver keeps that there was none.
func addressesOf(name string) (at []netip.Addr, err error) {
	zone := name
	var servers []*net.NS
	for ; strings.Contains(zone, "."); _, zone, _ = strings.Cut(zone, ".") {
		if servers, err = net.LookupNS(zone); err == nil && len(servers) > 0 {
			break
		}
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("no servers of its zone: %w", err)
	}
	own := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(servers[0].Host, "53"))
	}}
	for began := time.Now(); ; time.Sleep(3 * time.Second) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		at, err = own.LookupNetIP(ctx, "ip4", name+".")
		cancel()
		if err == nil && len(at) > 0 || time.Since(began) > 90*time.Second {
			return at, err
		}
	}
}

func liveTickets(t *testing.T, name string, at []netip.Addr, f carrier.Fingerprint, ours bool, say func(string, ...any) string) {
	var keep *carrier.Tickets
	const (
		no = iota
		yes
		ifAnew // where the connection goes on with no session
	)
	// one makes a connection to the address numbered to, with the tickets of the one numbered
	// of, and has the page if reads says so, with which the tickets come, and which of
	// Cloudflare's sites it is at.
	one := func(what string, to, of, reads int) (resumed bool, site string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var tcp *net.TCPConn
		began := time.Now()
		o := carrier.Options{Fingerprint: f, Tickets: keep.At(at[of].String())}
		conn, _, err := o.DialTLS(ctx, name, []string{"http/1.1"}, func(ctx context.Context) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", netip.AddrPortFrom(at[to], 443).String())
			if err == nil {
				tcp = c.(*net.TCPConn)
			}
			return c, err
		})
		if err != nil {
			t.Fatal(say("%s: %v", what, err))
		}
		defer conn.Close()
		took, w := time.Since(began), wireOf(t, tcp)
		resumed = carrier.Resumed(conn)
		if reads == yes || reads == ifAnew && !resumed {
			conn.SetDeadline(time.Now().Add(15 * time.Second))
			fmt.Fprintf(conn, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\n\r\n", name)
			answer, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(say("%s: %v", what, err))
			}
			b, _ := io.ReadAll(answer.Body)
			answer.Body.Close()
			for _, line := range strings.Split(string(b), "\n") {
				if s, ok := strings.CutPrefix(line, "colo="); ok {
					site = s
				}
			}
			t.Logf("%s: gone on with: %v, in %v: %v; then %d tickets are kept, at %s", what, resumed, took.Round(time.Millisecond), w, keep.Len(at[of].String()), site)
			return resumed, site
		}
		t.Logf("%s: gone on with: %v, in %v: %v", what, resumed, took.Round(time.Millisecond), w)
		return resumed, ""
	}
	// One site does not take what another gave, and from some places every other connection
	// comes to another: there it is begun anew.
	for try := 1; ; try++ {
		keep = &carrier.Tickets{}
		resumed, gave := one("the first", 0, 0, yes)
		if resumed {
			t.Error("the first goes on with a session")
		}
		taken, site := one("with a ticket", 0, 0, yes)
		if taken && len(at) > 1 {
			one("with it at another address", 1, 0, no)
		}
		for taken && keep.Len(at[0].String()) > 1 {
			taken, site = one("with another", 0, 0, ifAnew)
		}
		if taken {
			break
		}
		if site == gave || try == 60 {
			t.Error("a ticket is not taken")
			return
		}
		t.Log("the connection came to another site")
	}
	for i := range 3 {
		one(fmt.Sprintf("with the last, time %d", i+1), 0, 0, no)
	}
	if !ours {
		return
	}
	// A cookie of the size of the session's first message with a hello of a short connection.
	secret := make([]byte, 2+32+48+16+1+16+27)
	rand.Read(secret)
	said := base64.RawURLEncoding.EncodeToString(secret)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var tcp *net.TCPConn
	conn, _, err := carrier.Options{Fingerprint: f, Tickets: keep.At(at[0].String())}.DialTLS(ctx, name, []string{"http/1.1"}, func(ctx context.Context) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", netip.AddrPortFrom(at[0], 443).String())
		if err == nil {
			tcp = c.(*net.TCPConn)
		}
		return c, err
	})
	if err != nil {
		t.Fatal(say("%v", err))
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	cfg, err := websocket.NewConfig("wss://"+name+"/chat", "https://"+name)
	if err != nil {
		t.Fatal(say("%v", err))
	}
	cfg.Header = http.Header{"Cookie": {"sid=" + said}}
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		t.Fatal(say("the WebSocket: %v", err))
	}
	got := make([]byte, len(said))
	if _, err := io.ReadFull(ws, got); err != nil || string(got) != said {
		t.Errorf("a cookie of %d characters came as another (%v)", len(said), err)
	}
	t.Logf("a cookie of %d characters came to the server as it was; to its answer: %v", len(said), wireOf(t, tcp))
}

// A way through Cloudflare itself, of short connections alone: what the client says with the
// request comes to the server, and what the server answers to it in the answer's cookie comes
// back, as they go on saying it so; and how many packets making one takes. In each form a
// way through a CDN has.
func TestLiveShortConnections(t *testing.T) {
	program := os.Getenv("NOVRA_CLOUDFLARED")
	if program == "" {
		t.Skip("NOVRA_CLOUDFLARED names no program")
	}
	port, p := freePort(t, false), &passing{}
	between := httptest.NewServer(p.before(port))
	t.Cleanup(between.Close)
	host := throughQuickTunnel(t, program, between.Listener.Addr().(*net.TCPAddr).Port)
	say := hidden([]string{host})
	at, err := addressesOf(host)
	if err != nil || len(at) == 0 {
		t.Fatal(say("%v", err))
	}
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", port), Host: host, Path: "/a-secret-path"})
	})
	_, by := waysOf(t, ts)
	dest, body := payloadServer(t, 1<<20)
	for _, way := range []string{"cdn:whole", "cdn:split", "cdn:disorder", "cdn:records", "cdn:oob", "cdn:decoy"} {
		t.Run(way, func(t *testing.T) {
			c := withOptions(t, by[way], func(o map[string]any) {
				o["servers"], o["server"] = []string{}, netip.AddrPortFrom(at[0], 443).String()
			})
			requests, asked, answered, _, _ := p.saw()
			env := overShortOnes(60)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			ch, err := chain.Build(ctx, builtin.Registry(), env, c)
			if err != nil {
				t.Fatal(say("%v", err))
			}
			defer ch.Close()
			began := time.Now()
			if got, err := fetch(t, ch, dest.URL); err != nil || !bytes.Equal(got, body) {
				t.Fatal(say("fetched %d bytes, %v", len(got), err))
			}
			took := time.Since(began)
			made, said, back, _, _ := p.saw()
			made, said, back = made-requests, said-asked, back-answered
			mid, least, known := env.Limits().Setup()
			t.Logf("1 MiB in %v over %d connections, %d said what they are with the request, %d were answered so; making one takes %d packets, %d at the least (of %d)", took.Round(time.Millisecond), made, said, back, mid, least, known)
			if made < 2*atTheEnd || said < made-1 || back < said-atTheEnd {
				t.Error("they are not made so")
			}
		})
	}
}
