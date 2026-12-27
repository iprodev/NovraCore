// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

// aHook takes what webhooks are told.
type aHook struct {
	mu     sync.Mutex
	told   []map[string]any
	header []http.Header
	paths  []string
}

func (h *aHook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	json.Unmarshal(b, &m)
	h.mu.Lock()
	h.told, h.header, h.paths = append(h.told, m), append(h.header, r.Header), append(h.paths, r.Method+" "+r.URL.Path)
	h.mu.Unlock()
}

func (h *aHook) all() []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]map[string]any{}, h.told...)
}

func address(t *testing.T, s string) transport.Address {
	t.Helper()
	a, err := transport.ParseAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// A webhook is told what Xray's is told, under the same names.
func TestWhatAWebhookIsTold(t *testing.T) {
	who := asker{user: "ali", device: "d:1", from: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.7:4000")}, inbounds: []string{"ssh", "ssh:22"}}
	q := router.Query{Network: "tcp", Dst: address(t, "198.51.100.1:443"), Name: "www.a.test", Protocol: "tls"}
	b, _ := json.Marshal(eventOf(who, q, "block", time.Unix(1771886901, 0)))
	want := `{"email":"ali","level":null,"protocol":"tls","network":"tcp","source":"192.0.2.7:4000","destination":"www.a.test:443",` +
		`"originalTarget":"tcp:198.51.100.1:443","routeTarget":null,"inboundTag":"ssh:22","inboundName":"ssh","inboundLocal":null,"outboundTag":"block","ts":1771886901}`
	if string(b) != want {
		t.Errorf("told\n%s\nwant\n%s", b, want)
	}
	b, _ = json.Marshal(eventOf(asker{}, router.Query{Network: "udp", Dst: address(t, "[2001:db8::1]:53")}, "direct", time.Unix(1, 0)))
	want = `{"email":null,"level":null,"protocol":null,"network":"udp","source":null,"destination":"[2001:db8::1]:53",` +
		`"originalTarget":"udp:[2001:db8::1]:53","routeTarget":null,"inboundTag":null,"inboundName":null,"inboundLocal":null,"outboundTag":"direct","ts":1}`
	if string(b) != want {
		t.Errorf("told\n%s\nwant\n%s", b, want)
	}
}

func TestWebhooks(t *testing.T) {
	hook := &aHook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()
	socket := filepath.Join(t.TempDir(), "hook.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	overSocket := &aHook{}
	go http.Serve(ln, overSocket)
	defer ln.Close()

	var log strings.Builder
	var mu sync.Mutex
	h := newWebhooks(slog.New(slog.NewTextHandler(writerFunc(func(b []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return log.Write(b)
	}), nil)), time.Now)
	ev := func(user string) event {
		return eventOf(asker{user: user}, router.Query{Network: "tcp", Dst: address(t, "a.test:443")}, "block", time.Now())
	}

	// A user is told of once in a while, and each for itself; without it, each time.
	once := &router.Webhook{URL: srv.URL + "/once", Deduplication: 1, Headers: map[string]string{"X-API-Key": "k"}}
	for range 5 {
		h.fire(once, "ali", ev("ali"))
	}
	h.fire(once, "sara", ev("sara"))
	waitFor(t, "two are told of", func() bool { return len(hook.all()) == 2 })
	time.Sleep(50 * time.Millisecond)
	if all := hook.all(); len(all) != 2 || hook.header[0].Get("X-API-Key") != "k" || hook.header[0].Get("Content-Type") != "application/json" || hook.paths[0] != "POST /once" {
		t.Errorf("told %v, %v, %v", all, hook.header, hook.paths)
	}
	time.Sleep(time.Second)
	h.fire(once, "ali", ev("ali"))
	waitFor(t, "ali is told of again", func() bool { return len(hook.all()) == 3 })
	each := &router.Webhook{URL: srv.URL}
	for range 3 {
		h.fire(each, "ali", ev("ali"))
	}
	waitFor(t, "each time", func() bool { return len(hook.all()) == 6 })

	// Over a Unix socket, with a path and without one.
	for _, url := range []string{socket, socket + ":/alert"} {
		h.fire(&router.Webhook{URL: url}, "ali", ev("ali"))
		waitFor(t, "it is told over a socket", func() bool { return len(overSocket.all()) == 1 })
		if want := map[bool]string{true: "POST /alert", false: "POST /"}[strings.HasSuffix(url, "alert")]; overSocket.paths[0] != want {
			t.Errorf("%s: %s", url, overSocket.paths[0])
		}
		overSocket.mu.Lock()
		overSocket.told, overSocket.paths = nil, nil
		overSocket.mu.Unlock()
	}

	// What cannot be told is said once, and not where to: an address may hold a secret.
	h.fire(&router.Webhook{URL: "http://127.0.0.1:1/bot-secret"}, "ali", ev("ali"))
	waitFor(t, "it is said", func() bool { mu.Lock(); defer mu.Unlock(); return strings.Contains(log.String(), "could not be told") })
	mu.Lock()
	if strings.Contains(log.String(), "secret") || !strings.Contains(log.String(), "127.0.0.1:1") {
		t.Errorf("the log: %s", log.String())
	}
	mu.Unlock()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// One that does not answer holds nothing up, and does not gather what it is told.
func TestAWebhookThatHangs(t *testing.T) {
	hold := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hold }))
	defer srv.Close()
	defer close(hold)
	h := newWebhooks(slog.New(slog.DiscardHandler), time.Now)
	began := time.Now()
	for range 1000 {
		h.fire(&router.Webhook{URL: srv.URL}, "ali", event{})
	}
	if took := time.Since(began); took > time.Second || len(h.busy) != webhooksAtOnce {
		t.Errorf("a thousand took %v, and %d wait", took, len(h.busy))
	}
}

func TestWebhooksAreChecked(t *testing.T) {
	for name, c := range map[string]struct {
		w   router.Webhook
		bad string
	}{
		"an address":        {router.Webhook{URL: "https://a.test/x?y=z", Deduplication: 300, Headers: map[string]string{"X-Key": "a b"}}, ""},
		"a socket":          {router.Webhook{URL: "/run/x.sock"}, ""},
		"with a path":       {router.Webhook{URL: "/run/x.sock:/alert"}, ""},
		"abstract":          {router.Webhook{URL: "@name:/alert"}, ""},
		"abstract, padded":  {router.Webhook{URL: "@@name"}, ""},
		"nothing":           {router.Webhook{}, "url"},
		"no scheme":         {router.Webhook{URL: "a.test/x"}, "url"},
		"another scheme":    {router.Webhook{URL: "ftp://a.test/x"}, "url"},
		"no name":           {router.Webhook{URL: "@:/x"}, "url"},
		"less than none":    {router.Webhook{URL: "http://a.test", Deduplication: -1}, "deduplication"},
		"a header in two":   {router.Webhook{URL: "http://a.test", Headers: map[string]string{"X": "a\r\nY: b"}}, "headers"},
		"a header's colon":  {router.Webhook{URL: "http://a.test", Headers: map[string]string{"X:": "a"}}, "headers"},
		"a header, no name": {router.Webhook{URL: "http://a.test", Headers: map[string]string{"": "a"}}, "headers"},
	} {
		r := Routing{Rules: []RoutingRule{{Port: []string{"80"}, Outbound: "direct", Webhook: &c.w}}}
		if err := r.Validate(); (c.bad == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.bad) {
			t.Errorf("%s: %v", name, err)
		}
	}
	to, socket, err := webhookTo("@@padded:/webhook")
	if err != nil || to != "http://localhost/webhook" || len(socket) != 108 || !strings.HasPrefix(socket, "@padded\x00") {
		t.Errorf("a padded one: %q, %d bytes, %v", to, len(socket), err)
	}
	if to, socket, _ := webhookTo("/run/x.sock"); to != "http://localhost/" || socket != "/run/x.sock" {
		t.Errorf("a socket: %q, %q", to, socket)
	}
}

// The whole of it, through a real server: rules that ask who, by which way and what a request
// says; a balancer whose outbounds stop; and a webhook that hears of each.
func TestRoutingAsXrays(t *testing.T) {
	one, two := newProxy(t), newProxy(t)
	hook := &aHook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()
	bob, _ := NewUser("bob")
	var ways []string
	ts := startServer(t, func(f *File) {
		f.Users = append(f.Users, bob)
		ways = []string{f.Inbounds[0].Listen, f.Inbounds[1].Listen}
		_, port, _ := net.SplitHostPort(ways[0])
		f.Routing = &Routing{
			Outbounds: []Outbound{one.as("w1"), two.as("w2")},
			Balancers: []Balancer{{Tag: "w", Selector: []string{"w"}, Strategy: Strategy{Type: StrategyRoundRobin}}},
			Rules: []RoutingRule{
				{RuleTag: "bob may not", User: []string{"bob"}, DomainSuffix: []string{"alice.test"}, Outbound: OutboundBlock, Webhook: &router.Webhook{URL: srv.URL}},
				{InboundTag: []string{InboundDNS}, DomainSuffix: []string{"alice.test"}, Outbound: OutboundBlock},
				{SourceIP: []string{"!127.0.0.0/8"}, DomainSuffix: []string{"alice.test"}, Outbound: OutboundBlock},
				{InboundTag: []string{"tls:" + port}, DomainSuffix: []string{"way.test"}, Outbound: "w1"},
				{Attrs: map[string]string{"x-kind": "^big$"}, Outbound: "w2"},
				{DomainSuffix: []string{"pool.test"}, Outbound: "w"},
				{DomainSuffix: []string{"nowhere.test"}, Outbound: OutboundBlock},
			},
		}
	})
	connected := func(user string) func(url string, header ...string) error {
		t.Helper()
		link, err := ts.UserLink(user)
		if err != nil {
			t.Fatal(err)
		}
		ch, err := connect(t, link, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ch.Close() })
		client := clientOver(t, ch)
		return func(url string, header ...string) error {
			req, _ := http.NewRequest("GET", url, nil)
			for i := 0; i+1 < len(header); i += 2 {
				req.Header.Set(header[i], header[i+1])
			}
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			_, err = io.Copy(io.Discard, resp.Body)
			return err
		}
	}
	alice, bobs := connected("alice"), connected("bob")
	dest, _ := payloadServer(t, 1000)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(dest.URL, "http://"))
	site := func(name string) string { return fmt.Sprintf("http://%s:%s/", name, port) }
	asked := func() [2]int64 { return [2]int64{one.asked.Load(), two.asked.Load()} }

	// A site for one user alone. It is reached through nothing (alice.test is no real name:
	// that it is not found is no refusal of the rules').
	if err := bobs(site("alice.test")); err == nil {
		t.Error("bob reached alice's site")
	}
	waitFor(t, "the webhook heard of bob", func() bool { return len(hook.all()) == 1 })
	if m := hook.all()[0]; m["email"] != "bob" || m["destination"] != "alice.test:"+port || m["outboundTag"] != "block" || m["inboundName"] != "tls" || !strings.HasPrefix(fmt.Sprint(m["source"]), "127.0.0.1:") {
		t.Errorf("the webhook was told %v", m)
	}
	alice(site("alice.test"))
	if n := len(hook.all()); n != 1 {
		t.Errorf("the webhook was told %d times", n)
	}

	// By the way in, and by what the request says.
	if err := alice(site("way.test")); err != nil || asked() != [2]int64{1, 0} {
		t.Errorf("by the way in: %v, asked %v", err, asked())
	}
	if err := alice(dest.URL, "X-Kind", "big"); err != nil || asked() != [2]int64{1, 1} {
		t.Errorf("by a header: %v, asked %v", err, asked())
	}
	if err := alice(dest.URL, "X-Kind", "bigger"); err != nil || asked() != [2]int64{1, 1} {
		t.Errorf("by another header: %v, asked %v", err, asked())
	}

	// In turn; and when one stops the connection that finds it out goes on through the
	// other, as all that follow do for a while.
	for range 4 {
		if err := alice(site("pool.test")); err != nil {
			t.Error(err)
		}
	}
	if got := asked(); got != [2]int64{3, 3} {
		t.Errorf("in turn: asked %v", got)
	}
	one.stop()
	for i := range 4 {
		if err := alice(site("pool.test")); err != nil {
			t.Errorf("number %d with one that stopped: %v", i+1, err)
		}
	}
	if got := asked(); got != [2]int64{3, 7} {
		t.Errorf("with one that stopped: asked %v", got)
	}
	two.stop()
	if err := alice(site("pool.test")); err == nil {
		t.Error("with none that answers a site was reached")
	}

	// The tester goes by the same rules.
	for _, c := range []struct {
		ask  RouteTest
		want RouteResult
	}{
		{RouteTest{Destination: "alice.test", User: "bob"}, RouteResult{Outbound: "block", Why: "rule 2", Rule: 2, RuleTag: "bob may not"}},
		{RouteTest{Destination: "alice.test", User: "alice", SourceIP: "127.0.0.1"}, RouteResult{Outbound: "direct", Why: "default"}},
		{RouteTest{Destination: "alice.test", User: "alice", SourceIP: "192.0.2.1"}, RouteResult{Outbound: "block", Why: "rule 4", Rule: 4}},
		{RouteTest{Destination: "alice.test", InboundTag: "dns:53"}, RouteResult{Outbound: "block", Why: "rule 3", Rule: 3}},
		{RouteTest{Destination: "192.0.2.1:80", Attrs: map[string]string{"X-Kind": "big"}}, RouteResult{Outbound: "w2", Why: "rule 6", Rule: 6}},
		{RouteTest{Destination: "192.0.2.1:80", Protocol: "bittorrent"}, RouteResult{Outbound: "block", Why: "rule 1", Rule: 1}},
	} {
		var got RouteResult
		if _, err := ts.call("POST", "/api/routing/test", c.ask, &got); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: %+v, %v", c.ask, got, err)
		}
	}
	if n := len(hook.all()); n != 1 {
		t.Errorf("the tester told the webhook: %d", n)
	}
}

// A rule about torrents tells its webhook whose they were, once in a while for each.
func TestAWebhookForTorrents(t *testing.T) {
	hook := &aHook{}
	srv := httptest.NewServer(hook)
	defer srv.Close()
	ts := startServer(t, func(f *File) {
		f.Routing = &Routing{Rules: []RoutingRule{{Protocol: []string{"bittorrent"}, Outbound: OutboundBlock, Webhook: &router.Webhook{URL: srv.URL, Deduplication: 60}}}}
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := connect(t, link, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	through, err := ch.Dialer()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	go func() {
		for {
			c, err := peer.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	for range 3 {
		conn, err := through.DialStream(t.Context(), address(t, peer.Addr().String()))
		if err != nil {
			continue // known for a peer by now
		}
		conn.Write([]byte("\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00"))
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		io.Copy(io.Discard, conn)
		conn.Close()
	}
	waitFor(t, "the webhook heard of it", func() bool { return len(hook.all()) > 0 })
	time.Sleep(100 * time.Millisecond)
	all := hook.all()
	if len(all) != 1 || all[0]["email"] != "alice" || all[0]["protocol"] != "bittorrent" || all[0]["outboundTag"] != "block" {
		t.Errorf("told %v", all)
	}
}
