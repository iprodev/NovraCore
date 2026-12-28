// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

// passing is a CDN that passes on what comes for host, and notes the cookies.
type passing struct {
	addr string
	ca   []byte
	// drops has it leave the cookies out of what the server answers.
	drops bool
	// refuses has it answer that it does not pass on what comes for the name; and mute, that
	// it answers no hello that is without the large key of a browser of today.
	refuses, mute bool
	// most, if not 0, is how many bytes a packet holds at the most; and stays, for how long
	// the way is kept once all came.
	most  int
	stays time.Duration

	mu       sync.Mutex
	requests int
	asked    []string // the cookie of each request that had one
	answered int      // how many answers had one
	resumed  int      // how many came with a ticket
	small    int      // how many hellos came without that key
}

// hellos has cfg see to the hellos that come.
func (p *passing) hellos(cfg *tls.Config) {
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(h.SupportedCurves, tls.X25519MLKEM768) {
			return nil, nil
		}
		p.mu.Lock()
		p.small++
		p.mu.Unlock()
		if p.mute {
			<-h.Context().Done()
		}
		return nil, nil
	}
}

// before is what passes on what comes to the server at port here.
func (p *passing) before(port int) http.Handler {
	to, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	proxy := httputil.NewSingleHostReverseProxy(to)
	proxy.ModifyResponse = func(r *http.Response) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		if r.Header.Get("Set-Cookie") != "" {
			p.answered++
		}
		if p.drops {
			r.Header.Del("Set-Cookie")
		}
		return nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.requests++
		if c := r.Header.Get("Cookie"); c != "" {
			p.asked = append(p.asked, c)
		}
		if r.TLS != nil && r.TLS.DidResume {
			p.resumed++
		}
		refuses := p.refuses
		p.mu.Unlock()
		if refuses {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

func startPassing(t *testing.T, ip, host string, origin int, change func(*passing)) *passing {
	t.Helper()
	p := &passing{}
	if change != nil {
		change(p)
	}
	ca, cert := testCA(t, host)
	p.ca = ca
	ln, err := (&net.ListenConfig{Control: segmentsOf(p.most)}).Listen(context.Background(), "tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("no listening on %s: %v", ip, err)
	}
	p.addr = ln.Addr().String()
	web := httptest.NewUnstartedServer(p.before(origin))
	web.Listener = ln
	web.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	p.hellos(web.TLS)
	web.StartTLS()
	t.Cleanup(web.CloseClientConnections)
	return p
}

func (p *passing) saw() (requests, asked, answered, resumed int, last string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := len(p.asked); n > 0 {
		last = p.asked[n-1]
	}
	return p.requests, len(p.asked), p.answered, p.resumed, last
}

// overShortOnes is an Env in which a way goes over short connections from the first, as where
// it was learned that the network stops each after so many packets.
func overShortOnes(packets int) transport.Env {
	lim := limits.New(limits.Learned{Short: true, Known: 1, Alone: true, At: time.Now(),
		Stops: []limits.Stop{{At: time.Now(), Carried: limits.Carried{Packets: packets, Bytes: 30 << 10, Lived: time.Second}}}}, nil, nil).WithHellos(limits.NewHellos(time.Time{}, nil))
	return transport.Env{Limits: func() *limits.Limits { return lim }}
}

// carriesOverShortOnes starts a server with a way through a CDN for host, at port, and
// returns what fetches 1 MB over it, by short connections alone, as where the network stops
// one after so many packets, through a CDN of the test's, and says how many packets making
// one took.
func carriesOverShortOnes(t *testing.T, host string, packets int) (port int, over func(*passing) int) {
	t.Helper()
	port = freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", port), Host: host, Path: "/a-secret-path"})
	})
	_, by := waysOf(t, ts)
	dest, body := payloadServer(t, 1<<20)
	return port, func(p *passing) int {
		t.Helper()
		env := overShortOnes(packets)
		c := withOptions(t, by["cdn:whole"], func(o map[string]any) { o["server"], o["ca"] = p.addr, string(p.ca) })
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		ch, err := chain.Build(ctx, builtin.Registry(), env, c)
		if err != nil {
			t.Fatal(err)
		}
		defer ch.Close()
		if got, err := fetch(t, ch, dest.URL); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("fetched %d bytes, %v", len(got), err)
		}
		time.Sleep(p.stays)
		setup, _, _ := env.Limits().Setup()
		return setup
	}
}

// atTheEnd is how many connections may be on their way as a way ends, at the most: the server
// has no use for those any more.
const atTheEnd = 16

// A short connection through a CDN says what it is with the request that opens it, all but
// the first, and goes on with an earlier one's TLS session; where the CDN leaves out what the
// server answers to that, they are made as before after a few. What they carry is the same.
func TestShortConnectionsSayWhatTheyAreWithTheirRequest(t *testing.T) {
	const host = "early.novra.test"
	port, over := carriesOverShortOnes(t, host, 90)
	p := startPassing(t, "127.0.0.2", host, port, nil)
	setup := over(p)
	requests, asked, answered, resumed, last := p.saw()
	t.Logf("%d connections, %d with a cookie, of which %d were answered so; %d with a ticket; making one took %d packets", requests, asked, answered, resumed, setup)
	if requests < 2*atTheEnd || asked < requests-1 || answered < asked-atTheEnd || resumed < requests-6 {
		t.Error("they were not made so")
	}
	// What comes right behind the answer is no part of that. (A packet holds more here than on
	// a line, so that it is fewer.)
	if setup > 11 {
		t.Errorf("making one is said to take %d packets", setup)
	}

	// The same request again is one like any that opens a WebSocket: nothing says that there
	// was one before, and what comes on it is not taken for the session's.
	again := func(cookie string) *http.Response {
		t.Helper()
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "GET /a-secret-path HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://%s\r\nSec-WebSocket-Version: 13\r\nCookie: %s\r\n\r\n", host, host, cookie)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for what, cookie := range map[string]string{"one there was": last, "not one of ours": "sid=0123456789abcdef; theme=dark", "too long": "sid=" + strings.Repeat("a", 4000), "none": "a=b"} {
		if resp := again(cookie); resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Set-Cookie") != "" {
			t.Errorf("%s: answered %s, with %q", what, resp.Status, resp.Header.Get("Set-Cookie"))
		}
	}

	drops := startPassing(t, "127.0.0.3", host, port, func(p *passing) { p.drops = true })
	over(drops)
	requests, asked, _, _, _ = drops.saw()
	t.Logf("the answers left out: %d connections, %d with a cookie", requests, asked)
	if asked < 2 || asked > atTheEnd || requests < 2*atTheEnd {
		t.Error("they go on saying it so")
	}
}

// To a server of before nothing is said so; they go on with an earlier one's TLS session all
// the same.
func TestShortConnectionsToAServerOfBefore(t *testing.T) {
	const host = "before.novra.test"
	t.Cleanup(func() { session.ServerOfBefore.Store(false) })
	session.ServerOfBefore.Store(true)
	port, over := carriesOverShortOnes(t, host, 90)
	p := startPassing(t, "127.0.0.4", host, port, nil)
	over(p)
	if requests, asked, _, resumed, _ := p.saw(); asked > 0 || requests < 2*atTheEnd || resumed < requests-6 {
		t.Errorf("%d connections, %d with a cookie, %d with a ticket", requests, asked, resumed)
	}
}

// Where the network lets few packets of each through they begin with a hello that is one
// packet, all but the first; and where none of these has an answer, with the usual one again
// after a few. Where it lets more through none does.
func TestShortConnectionsBeginWithASmallerHello(t *testing.T) {
	const host = "small.novra.test"
	port, over := carriesOverShortOnes(t, host, 45)
	smalls := func(p *passing) (small, requests int) {
		requests, _, _, _, _ = p.saw()
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.small, requests
	}
	p := startPassing(t, "127.0.0.2", host, port, nil)
	over(p)
	small, requests := smalls(p)
	t.Logf("%d connections, %d with the smaller hello", requests, small)
	if requests < 2*atTheEnd || small < requests-1 {
		t.Error("they do not begin so")
	}
	mute := startPassing(t, "127.0.0.3", host, port, func(p *passing) { p.mute = true })
	began := time.Now()
	over(mute)
	small, requests = smalls(mute)
	t.Logf("where it has no answer: %d with it, and %d connections, in %v", small, requests, time.Since(began).Round(100*time.Millisecond))
	if small < 2 || small > 2*atTheEnd || requests < 2*atTheEnd || time.Since(began) > 3500*time.Millisecond {
		t.Error("they go on beginning so, or are waited for long")
	}
	port, over = carriesOverShortOnes(t, "more."+host, 90)
	more := startPassing(t, "127.0.0.4", "more."+host, port, nil)
	over(more)
	if small, requests = smalls(more); small > 0 || requests < atTheEnd {
		t.Errorf("where more gets through: %d with it, of %d", small, requests)
	}
}

// An address of the CDN's that says that it does not pass on what comes for the name is
// neither the one that is tried first from then on nor one that stands in the way of the
// others; one at which the server answered is.
func TestAnAddressThatIsNotForTheName(t *testing.T) {
	const host = "refused.novra.test"
	port := freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", port), Host: host, Path: "/a-secret-path"},
			Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", freePort(t, false)), Host: "x." + host, Path: "/another-secret"})
	})
	_, by := waysOf(t, ts)
	not := startPassing(t, "127.0.0.2", host, port, func(p *passing) { p.refuses = true })
	is := startPassing(t, "127.0.0.3", host, port, nil)
	c := withOptions(t, by["cdn:whole"], func(o map[string]any) {
		o["servers"], o["server"], o["ca"] = []string{not.addr}, is.addr, string(not.ca)+string(is.ca)
	})
	for try := range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, c)
		cancel()
		if err != nil {
			t.Fatalf("try %d: %v", try, err)
		}
		ch.Close()
	}
	refused, _, _, _, _ := not.saw()
	passed, _, _, _, _ := is.saw()
	if refused != 1 || passed != 3 {
		t.Errorf("the one that is not for it was asked %d times, the other %d", refused, passed)
	}
}
