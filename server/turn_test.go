// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pion/turn/v4"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// A WebRTC way through relays: this server's own TURN way, the same
// named by its URLs and secret, and Cloudflare's (here a stand-in, its
// credentials made for the same relay). Each is a way of its own in the
// link, and carries.
func TestWebRTCThroughRelays(t *testing.T) {
	webrtcPort, turnPort := freePort(t, true), freePort(t, true)
	const secret = "the-relays-shared-secret"
	relayURLs := []string{fmt.Sprintf("turn:127.0.0.1:%d?transport=udp", turnPort), fmt.Sprintf("turn:127.0.0.1:%d?transport=tcp", turnPort)}

	// Cloudflare, as far as asking for credentials goes.
	asked := 0
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.Header.Get("Authorization") != "Bearer the-token" || !strings.HasSuffix(r.URL.Path, "/the-key/credentials/generate-ice-servers") {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		var body struct{ TTL int }
		json.NewDecoder(r.Body).Decode(&body)
		user, pass, _ := turn.GenerateLongTermTURNRESTCredentials(secret, "cf", time.Duration(body.TTL)*time.Second)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{"iceServers": []map[string]any{
			{"urls": []string{"stun:stun.example:3478"}},
			{"urls": append([]string{"turns:127.0.0.1:1?transport=tcp"}, relayURLs...), "username": user, "credential": pass},
		}})
	}))
	defer cf.Close()
	was := cloudflareAPI
	cloudflareAPI = cf.URL + "/v1/turn/keys/"
	defer func() { cloudflareAPI = was }()

	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundWebRTC, Listen: fmt.Sprintf("127.0.0.1:%d", webrtcPort), Address: "127.0.0.1",
				User: "abcd", Secret: "aLongEnoughIcePassword24", Relays: []Relay{
					{Own: true},
					{URLs: relayURLs, Secret: secret},
					{CloudflareKey: "the-key", CloudflareToken: "the-token"},
				}},
			Inbound{Type: InboundTURN, Listen: fmt.Sprintf("127.0.0.1:%d", turnPort), Address: "127.0.0.1", Secret: secret, Peers: []string{"127.0.0.1"}})
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var ways []config.Chain
	for _, c := range p.Chains {
		if strings.Contains(c.Stages(), "webrtc") {
			ways = append(ways, c)
		}
	}
	if len(ways) != 4 || ways[0].Stages() != "relay > webrtc > direct" || ways[1].Stages() != "relay > webrtc:relay > direct" {
		t.Fatalf("the WebRTC ways: %v", ways)
	}
	withOptions(t, ways[3], func(o map[string]any) {
		urls := fmt.Sprint(o["relays"])
		if !strings.Contains(urls, "transport=udp") || strings.Contains(urls, "stun:") || strings.Index(urls, "transport=udp") > strings.Index(urls, "turns:") {
			t.Errorf("Cloudflare's relay, its TURN URLs, UDP first: %s", urls)
		}
	})
	if asked != 1 {
		t.Errorf("Cloudflare was asked %d times", asked)
	}
	if _, err := ts.UserLink("alice"); err != nil || asked != 1 {
		t.Errorf("a link asked for again asked Cloudflare again (%d), %v", asked, err)
	}

	dest, body := payloadServer(t, 256<<10)
	for i, c := range ways[1:] {
		ch, err := build(t, c, 30*time.Second)
		if err != nil {
			t.Fatalf("relay %d: %v", i, err)
		}
		got, err := fetch(t, ch, dest.URL)
		if err != nil || !bytes.Equal(got, body) {
			ch.Close()
			t.Fatalf("relay %d: fetched %d bytes, %v", i, len(got), err)
		}
		// All three relays here are this server's own TURN way: the
		// session comes from the client behind it, not from the relay.
		// (Read before the channel is closed: closing it ends its relay.)
		froms := wayFroms(ts.Server, "alice")
		ts.relayed.mu.Lock()
		clients := map[string]bool{}
		for _, c := range ts.relayed.byPort {
			clients[c.client.String()] = true
		}
		relays := len(ts.relayed.byPort)
		ts.relayed.mu.Unlock()
		ch.Close()
		if relays == 0 || len(froms) == 0 {
			t.Fatalf("relay %d: %d relays given, ways from %v", i, relays, froms)
		}
		for _, f := range froms {
			if !clients[f] {
				t.Errorf("relay %d: a way comes from %s, not from a client behind the relay %v", i, f, clients)
			}
		}
	}

	// A relay that does not take the user's credentials carries nothing.
	bad := withOptions(t, ways[2], func(o map[string]any) {
		rs := o["relays"].([]any)
		rs[0].(map[string]any)["credential"] = "not it"
	})
	if ch, err := build(t, bad, 20*time.Second); err == nil {
		_, err = fetch(t, ch, dest.URL)
		ch.Close()
		if err == nil {
			t.Error("a relay carried with wrong credentials")
		}
	}
	_ = io.Discard
}

// wayFroms are where the ways of a user's sessions come from.
func wayFroms(s *Server, user string) []string {
	s.book.mu.Lock()
	defer s.book.mu.Unlock()
	var out []string
	if a := s.book.byName[user]; a != nil {
		for l := range a.sessions {
			for w := range l.ways {
				out = append(out, w.From)
			}
		}
	}
	return out
}

// TestRelayedClients: a relay's port at this machine's address tells the
// client behind it, until its allocation is gone.
func TestRelayedClients(t *testing.T) {
	var r relayed
	client := &net.UDPAddr{IP: net.ParseIP("198.51.100.9"), Port: 5000}
	turnAt := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 3478}
	r.created(client, turnAt, "UDP", &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 40000})
	here := func(ip netip.Addr) bool { return ip == netip.MustParseAddr("10.0.0.4") }
	if c, ok := r.behind(&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 40000}, here); !ok || c.String() != "198.51.100.9:5000" {
		t.Errorf("behind the relay, at the address it was told at: %v %v", c, ok)
	}
	if c, ok := r.behind(&net.UDPAddr{IP: net.ParseIP("10.0.0.4"), Port: 40000}, here); !ok || c.String() != "198.51.100.9:5000" {
		t.Errorf("behind the relay, at another of the machine's addresses: %v %v", c, ok)
	}
	if _, ok := r.behind(&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 40001}, here); ok {
		t.Error("a port no relay has")
	}
	if _, ok := r.behind(&net.UDPAddr{IP: net.ParseIP("203.0.113.5"), Port: 40000}, here); ok {
		t.Error("another machine's address with a relay's port")
	}
	r.deleted(client, turnAt, "UDP")
	if _, ok := r.behind(&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 40000}, here); ok {
		t.Error("a relay that is gone")
	}
}

// TestRelayAddressOf: a TURN way named by a name tells its relays at the
// name's IPv4 address, whatever order the addresses come in.
func TestRelayAddressOf(t *testing.T) {
	both := func(string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("2001:db8::7"), net.ParseIP("192.0.2.7")}, nil
	}
	only6 := func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("2001:db8::7")}, nil }
	none := func(string) ([]net.IP, error) { return nil, errors.New("no such name") }
	for _, c := range []struct {
		address string
		lookup  func(string) ([]net.IP, error)
		ip, on  string
	}{
		{"relay.example:3478", both, "192.0.2.7", "0.0.0.0"},
		{"relay.example:3478", only6, "2001:db8::7", "::"},
		{"relay.example:3478", none, "0.0.0.0", "0.0.0.0"},
		{"198.51.100.4:3478", none, "198.51.100.4", "0.0.0.0"},
		{"[2001:db8::9]:3478", both, "2001:db8::9", "::"},
	} {
		a, err := transport.ParseAddress(c.address)
		if err != nil {
			t.Fatal(err)
		}
		ip, on := relayAddressOf(a, c.lookup)
		if ip.String() != c.ip || on != c.on {
			t.Errorf("%s: %s on %s, want %s on %s", c.address, ip, on, c.ip, c.on)
		}
	}
}
