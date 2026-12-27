// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

func TestWhetherTorrentsAreBlocked(t *testing.T) {
	bt := func(outbound string) []router.Rule {
		return []router.Rule{{Protocol: []string{"bittorrent"}, Outbound: outbound}}
	}
	for name, c := range map[string]struct {
		r    *Routing
		want bool
	}{
		"no routing":              {nil, true},
		"one that says nothing":   {&Routing{Default: OutboundDirect}, true},
		"blocked":                 {&Routing{Torrents: TorrentsBlock}, true},
		"allowed":                 {&Routing{Torrents: TorrentsAllow}, false},
		"a rule sends it on":      {&Routing{Rules: bt(OutboundDirect)}, false},
		"a rule through a proxy":  {&Routing{Rules: bt("warp")}, false},
		"a rule blocks it":        {&Routing{Rules: bt(OutboundBlock)}, true},
		"a rule for all else":     {&Routing{Rules: []router.Rule{{Port: []string{"1-65535"}, Outbound: OutboundDirect}}}, true},
		"a rule for another kind": {&Routing{Rules: []router.Rule{{Protocol: []string{"quic"}, Outbound: OutboundDirect}}}, true},
	} {
		if got := c.r.BlocksTorrents(); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if err := (&Routing{Torrents: "some"}).Validate(); err == nil || !strings.Contains(err.Error(), "torrents") {
		t.Errorf("a word of no meaning: %v", err)
	}
	for _, r := range []Routing{{Torrents: TorrentsBlock}, {Torrents: TorrentsAllow}} {
		if err := r.Validate(); err != nil {
			t.Error(err)
		}
	}
}

// A server's torrents are blocked with nothing said in its file, over TCP and over UDP,
// and what is something else goes through; the API says so, allows them and blocks them
// again while the server runs, and an older panel, which says nothing of them, changes
// nothing in that.
func TestTorrentsAreBlockedUnlessAllowed(t *testing.T) {
	ts := startServer(t, nil)
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := connect(t, link, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	streams, err := ch.Dialer()
	if err != nil {
		t.Fatal(err)
	}
	datagrams, ok := ch.PacketDialer()
	if !ok {
		t.Fatal("the chain carries no datagrams")
	}
	const (
		peer = "\x13BitTorrent protocol\x00\x00\x00\x00\x00\x10\x00\x05"
		dht  = "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"
	)
	// echoes answers at a port of its own each time, since an address BitTorrent was spoken
	// to is not reached again.
	echoed := func(network, said string) bool {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		buf := make([]byte, 256)
		if network == "tcp" {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				if c, err := ln.Accept(); err == nil {
					io.Copy(c, c)
					c.Close()
				}
			}()
			dst, _ := transport.ParseAddress(ln.Addr().String())
			c, err := streams.DialStream(ctx, dst)
			if err != nil {
				t.Fatalf("%q: %v", said, err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			c.Write([]byte(said))
			n, _ := io.ReadFull(c, buf[:len(said)])
			return string(buf[:n]) == said
		}
		echo, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer echo.Close()
		go func() {
			b := make([]byte, 2048)
			for {
				n, from, err := echo.ReadFrom(b)
				if err != nil {
					return
				}
				echo.WriteTo(b[:n], from)
			}
		}()
		dst, _ := transport.ParseAddress(echo.LocalAddr().String())
		c, err := datagrams.DialPacket(ctx, dst)
		if err != nil {
			t.Fatalf("%q: %v", said, err)
		}
		defer c.Close()
		for range 3 {
			c.WriteTo([]byte(said), nil)
			c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			if n, _, err := c.ReadFrom(buf); err == nil {
				return string(buf[:n]) == said
			}
		}
		return false
	}
	check := func(when string, torrents bool) {
		t.Helper()
		for _, c := range []struct {
			network, said string
			want          bool
		}{{"tcp", peer, torrents}, {"udp", dht, torrents}, {"tcp", "SSH-2.0-OpenSSH_9.6\r\n", true}, {"udp", "a game's own", true}} {
			if got := echoed(c.network, c.said); got != c.want {
				t.Errorf("%s: %q over %s went through: %v, want %v", when, c.said[:8], c.network, got, c.want)
			}
		}
	}
	say := func() (r Routing) {
		t.Helper()
		if _, err := ts.call("GET", "/api/routing", nil, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}

	check("with nothing said", false)
	if r := say(); r.Torrents != TorrentsBlock {
		t.Errorf("the API says %q", r.Torrents)
	}
	if _, err := ts.call("PUT", "/api/routing", Routing{Torrents: TorrentsAllow}, nil); err != nil {
		t.Fatal(err)
	}
	check("allowed", true)
	if r := say(); r.Torrents != TorrentsAllow {
		t.Errorf("the API says %q", r.Torrents)
	}
	if f, err := ReadFile(ts.path); err != nil || f.Routing == nil || f.Routing.Torrents != TorrentsAllow {
		t.Errorf("the file: %v, %+v", err, f.Routing)
	}
	// As a panel of before writes a routing: what it does not know is not in it.
	if _, err := ts.call("PUT", "/api/routing", json.RawMessage(`{"rules":[{"port":["25"],"outbound":"block"}]}`), nil); err != nil {
		t.Fatal(err)
	}
	check("once a panel of before wrote the routing", false)
	if _, err := ts.call("PUT", "/api/routing", Routing{Torrents: TorrentsBlock}, nil); err != nil {
		t.Fatal(err)
	}
	if f, err := ReadFile(ts.path); err != nil || f.Routing != nil {
		t.Errorf("what is so by itself is in the file: %v, %+v", err, f.Routing)
	}
	if code, err := ts.call("PUT", "/api/routing", Routing{Torrents: "sometimes"}, nil); code != http.StatusBadRequest {
		t.Errorf("a word of no meaning: %d, %v", code, err)
	}
}

// The public trackers' names come with Novra, and are read from a server's own list of
// sites where that has them.
func TestTheNamesOfTrackers(t *testing.T) {
	ts := startServer(t, nil)
	for end := time.Now().Add(10 * time.Second); ts.trackers.Load() == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the names were not read")
		}
	}
	if ts.isTracker("www.example.com") || ts.isTracker("") {
		t.Error("a site is taken for a tracker")
	}
	if !ts.isTracker("retracker.local") {
		t.Error("a public tracker is not known")
	}
	// The route tester says so, whichever routing it is asked by.
	for _, c := range []struct {
		dest string
		r    *Routing
		want RouteResult
	}{
		{"https://Retracker.local/announce", nil, RouteResult{Outbound: OutboundBlock, Why: "torrents"}},
		{"retracker.local", &Routing{Default: OutboundDirect}, RouteResult{Outbound: OutboundBlock, Why: "torrents"}},
		{"retracker.local", &Routing{Torrents: TorrentsAllow}, RouteResult{Outbound: OutboundDirect, Why: "no routing"}},
		{"www.example.com", nil, RouteResult{Outbound: OutboundDirect, Why: "no routing"}},
	} {
		var got RouteResult
		if _, err := ts.call("POST", "/api/routing/test", RouteTest{Destination: c.dest, Routing: c.r}, &got); err != nil || got.Outbound != c.want.Outbound || got.Why != c.want.Why {
			t.Errorf("%s by %+v: %+v, %v; want %+v", c.dest, c.r, got, err, c.want)
		}
	}
}
