// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package mobile

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/server"
)

var update = flag.Bool("update", false, "write down what the engine answers")

// answersFile is what an app's own tests read the engine's answers from.
const answersFile = "testdata/api.json"

// What the engine answers is written down, for the apps built on it to
// test themselves with. An app is written in another language, in a
// repository of its own, and tested without the engine; this file is what
// keeps the two from drifting apart. If an answer changes its shape, this
// test fails until the file is written again; an app then takes the new
// file with the new version of the core, and its tests fail until it reads
// the new shape.
//
//	go test ./mobile -run TestWhatTheAppReads -update
func TestWhatTheAppReads(t *testing.T) {
	apps, err := testpeer.NewApps(netip.MustParseAddr("198.18.110.2"))
	if err != nil {
		t.Fatal(err)
	}
	defer apps.Close()
	exits := testpeer.NewExits()
	// The stages Novra is built with, and a stand-in for the exits of the
	// profile that connects.
	registry := builtin.Registry()
	if err := registry.Register(exits.Spec()); err != nil {
		t.Fatal(err)
	}
	host := &phone{t: t, apps: apps}
	s, err := start(t.TempDir(), host, registry)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	answers := map[string]any{}
	// named are what differs from run to run in answers, and what it is
	// written as instead.
	var named []string
	ask := func(as, method string, params any) {
		t.Helper()
		raw := ""
		if params != nil {
			b, _ := json.Marshal(params)
			raw = string(b)
		}
		out, err := s.Call(method, raw)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		out = strings.NewReplacer(named...).Replace(out)
		answers[as] = steady(t, out)
	}
	settings := func() config.Settings {
		t.Helper()
		out, err := s.Call("settings.get", "")
		if err != nil {
			t.Fatal(err)
		}
		var v config.Settings
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	// A new app, before anything was done with it.
	ask("engine.status, new", "engine.status", nil)
	ask("profiles.list, none", "profiles.list", nil)
	ask("settings.get, new", "settings.get", nil)

	// A profile with two ways, and the settings the screen changes.
	link, err := config.EncodeLink(testpeer.ExitsProfile("home", "a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	ask("profiles.import", "profiles.import", map[string]any{"link": link})
	ask("profiles.list", "profiles.list", nil)
	ask("profiles.link", "profiles.link", map[string]any{"id": "home"})

	// The ways of a profile put in another order, as the screen does it:
	// read whole, written back with its chains reordered.
	ask("profiles.import, again", "profiles.import", map[string]any{"link": link})
	ask("profiles.get", "profiles.get", map[string]any{"id": "home-2"})
	var again map[string]any
	if err := json.Unmarshal([]byte(must(s.Call("profiles.get", `{"id":"home-2"}`))), &again); err != nil {
		t.Fatal(err)
	}
	chains := again["chains"].([]any)
	chains[0], chains[1] = chains[1], chains[0]
	ask("profiles.put", "profiles.put", map[string]any{"profile": again, "replace": true})
	ask("profiles.list, reordered", "profiles.list", nil)
	// And one of them turned off, the same way.
	chains[0].(map[string]any)["off"] = true
	ask("profiles.put, a way off", "profiles.put", map[string]any{"profile": again, "replace": true})
	ask("profiles.list, a way off", "profiles.list", nil)
	ask("profiles.delete, reordered", "profiles.delete", map[string]any{"id": "home-2"})
	changed := settings()
	changed.ConnectOnStart = "home"
	changed.Routing.Direct = []string{"iran"}
	changed.Health.Targets = []string{"health.test:443"}
	changed.TUN.DNS = []string{"tcp://198.51.100.99"}
	changed.DNSTunnel = config.DNSTunnelSettings{Resolvers: []string{"8.8.8.8", "tls://1.1.1.1"}, Record: "auto", Off: []string{"192.0.2.9"}}
	ask("settings.put", "settings.put", map[string]any{"settings": changed})
	ask("settings.get", "settings.get", nil)

	// The routing: what it makes of destinations, an Xray routing read
	// and put in place, and the lists it reads.
	ask("routing.check", "routing.check", map[string]any{"destinations": []string{"example.ir", "192.168.1.1:80", "example.com"}})
	xray := `{"outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
	  "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
	    {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
	    {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
	    {"type": "field", "domain": ["geosite:cn", "domain:example.cn"], "outboundTag": "direct"},
	    {"type": "field", "ip": ["geoip:cn", "geoip:private"], "outboundTag": "direct"},
	    {"type": "field", "domain": ["domain:work.example"], "outboundTag": "office"}]}}`
	ask("routing.import", "routing.import", map[string]any{"xray": xray, "outbounds": map[string]string{"office": "home"}})
	ask("routing.import, applied", "routing.import", map[string]any{"xray": xray, "outbounds": map[string]string{"office": "home"}, "apply": true})
	ask("routing.check, imported", "routing.check", map[string]any{"destinations": []string{"www.baidu.com", "git.work.example", "example.com"}})
	ask("geo.info", "geo.info", nil)
	_, err = s.Call("routing.import", `{"xray": "{\"routing\": "}`)
	answers["error, routing that is not Xray's"] = steady(t, err.Error())
	// The settings as they were, for what follows, with a rule that
	// sends a name through another profile, whose chain the status
	// lists once connected.
	officeLink, err := config.EncodeLink(testpeer.ExitsProfile("office", "o"))
	if err != nil {
		t.Fatal(err)
	}
	must(s.Call("profiles.import", `{"link":"`+officeLink+`"}`))
	changed.Routing.Rules = []router.Rule{{Domain: []string{"domain:office.test"}, Outbound: "office"}}
	ask("settings.put, back", "settings.put", map[string]any{"settings": changed})

	// A subscription of two servers, as the panel gives it: under the
	// page's title and with its picture, with what is left of the account
	// and how often to fetch it again. Named by the user, and kept in a
	// backup, which is taken back; then taken away whole.
	all := testpeer.ExitsProfile("novra-c1", "s1", "s2")
	all.Name = "Ali"
	de := testpeer.ExitsProfile("novra-c1-de", "s1")
	de.Name = "Frankfurt"
	icon := must(base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAYAAADED76LAAAAE0lEQVR42mMQ2bLqPz7MMDIUAAA/2JxBDaZNxwAAAABJRU5ErkJggg=="))
	iconSum := sha256.Sum256(icon)
	iconName := hex.EncodeToString(iconSum[:16])
	page := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/icon") {
			w.Write(icon)
			return
		}
		w.Header().Set("Novra-Icon", iconName)
		w.Header().Set("Subscription-Userinfo", "upload=1073741824; download=3221225472; total=10737418240; expire=1798761600")
		w.Header().Set("Profile-Update-Interval", "6")
		w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte("Novra")))
		w.Header().Set("Novra-Customer", "base64:"+base64.StdEncoding.EncodeToString([]byte("ali")))
		for _, p := range []config.Profile{all, de} {
			link, _ := config.EncodeLink(p)
			io.WriteString(w, link+"\n")
		}
	}))
	defer page.Close()
	pin := sha256.Sum256(page.Certificate().Raw)
	subURL := page.URL + "/sub/token#pin=" + hex.EncodeToString(pin[:])
	named = []string{subURL, "https://panel.example/sub/token#pin=00"}
	ask("profiles.import, subscription", "profiles.import", map[string]any{"url": subURL})
	for until := time.Now().Add(20 * time.Second); !strings.Contains(must(s.Call("profiles.list", "")), iconName); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the subscription's picture does not come")
		}
	}
	ask("profiles.list, subscription", "profiles.list", nil)
	ask("subscriptions.icon", "subscriptions.icon", map[string]any{"icon": iconName})
	ask("subscriptions.set", "subscriptions.set", map[string]any{"url": subURL, "hours": 12, "name": "Mine"})
	ask("profiles.list, subscription named", "profiles.list", nil)
	ask("backup.export", "backup.export", nil)
	backup := must(s.Call("backup.export", ""))
	ask("backup.import", "backup.import", map[string]any{"backup": json.RawMessage(backup), "no_settings": true})
	ask("subscriptions.delete", "subscriptions.delete", map[string]any{"url": subURL})
	ask("geo.reset", "geo.reset", nil)

	// What going wrong looks like.
	_, err = s.Call("engine.connect", `{"profile":"missing"}`)
	if err == nil {
		t.Fatal("a profile that is not there was connected")
	}
	answers["error, no such profile"] = steady(t, err.Error())

	// Connected: the answer to the call, the status, and what the
	// engine tells without being asked.
	ask("engine.connect", "engine.connect", map[string]any{"profile": "home"})
	host.await("connected")
	ask("engine.status, connected", "engine.status", nil)
	host.mu.Lock()
	events := append([]string(nil), host.events...)
	host.mu.Unlock()
	for _, event := range events {
		var e struct {
			Status *struct {
				State  string   `json:"state"`
				Trying []string `json:"trying"`
			} `json:"status"`
			Log *struct {
				Message string `json:"msg"`
			} `json:"log"`
		}
		if err := json.Unmarshal([]byte(event), &e); err != nil {
			t.Fatalf("an event that is not JSON: %s", event)
		}
		switch {
		case e.Status != nil && e.Status.State == "connected":
			answers["event, connected"] = steady(t, event)
		case e.Status != nil && e.Status.State == "connecting" && len(e.Status.Trying) > 0 && answers["event, trying"] == nil:
			answers["event, trying"] = steady(t, event)
		case e.Log != nil && e.Log.Message == "connected":
			answers["event, log"] = steady(t, event)
		}
	}
	for _, name := range []string{"event, connected", "event, log", "event, trying"} {
		if answers[name] == nil {
			t.Fatalf("the phone was not sent %q; it was sent %q", name, events)
		}
	}
	// A speed test, against a stand-in for the server it is made
	// against; and a faster way, which is looked for only for WARP over
	// MASQUE.
	speed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Meta-Colo", "FRA")
		switch r.URL.Path {
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			w.Write(make([]byte, n))
		case "/__up":
			io.Copy(io.Discard, r.Body)
		}
	}))
	defer speed.Close()
	exits.Forward("speed.test:80", speed.Listener.Addr().String())
	ask("engine.speed", "engine.speed", map[string]any{"url": "http://speed.test"})
	// Every profile pinged: the one connected through the tunnel, the
	// other on its own.
	ask("profiles.ping", "profiles.ping", map[string]any{"ids": []string{"home", "office"}, "url": "http://speed.test/ping", "timeout_ms": 5000})
	ask("profiles.ping, ways", "profiles.ping", map[string]any{"ids": []string{"office"}, "url": "http://speed.test/ping", "timeout_ms": 5000, "ways": true})
	_, err = s.Call("engine.faster", "")
	if err == nil {
		t.Fatal("a faster way was looked for for a chain that is not WARP over MASQUE")
	}
	answers["error, faster way for a chain that is not WARP over MASQUE"] = steady(t, err.Error())
	ask("engine.disconnect", "engine.disconnect", nil)
	_, err = s.Call("engine.speed", "")
	if err == nil {
		t.Fatal("a speed test was made with nothing connected")
	}
	answers["error, speed test with nothing connected"] = steady(t, err.Error())

	// A search for resolvers is for a profile that runs over DNS.
	_, err = s.Call("scan.start", `{"profile":"home"}`)
	if err == nil {
		t.Fatal("a search began for a profile with no DNS tunnel")
	}
	answers["error, scan of a profile with no DNS tunnel"] = steady(t, err.Error())
	// And a search of a CDN, for one with a way through a CDN.
	_, err = s.Call("cdn.scan", `{"profile":"home"}`)
	if err == nil {
		t.Fatal("a search of a CDN began for a profile with no way through one")
	}
	answers["error, cdn scan of a profile with no CDN way"] = steady(t, err.Error())
	ask("cdn.cancel", "cdn.cancel", nil)
	ask("profiles.delete", "profiles.delete", map[string]any{"id": "home"})
	// What holds of the ways through one: what their server gives, what the
	// user set, and what comes with Novra.
	edge, err := config.EncodeLink(cdnProfile(t))
	if err != nil {
		t.Fatal(err)
	}
	must(s.Call("profiles.import", `{"link":"`+edge+`"}`))
	changed.CDN.Forms = []string{"whole", "oob"}
	must(s.Call("settings.put", string(must(json.Marshal(map[string]any{"settings": changed})))))
	ask("cdn.now", "cdn.now", map[string]any{"id": "edge"})
	ask("warp.now", "warp.now", nil)
	changed.CDN = config.CDNSettings{}
	must(s.Call("settings.put", string(must(json.Marshal(map[string]any{"settings": changed})))))
	must(s.Call("profiles.delete", `{"id":"edge"}`))

	// One that does: of its two resolvers one is the tunnel's server and
	// the other does not answer, and the network's own is not there.
	// Only the network's own list, so that no resolver on the internet
	// is asked.
	changed.Discovery.Lists = []string{"system"}
	if _, err := s.Call("settings.put", string(must(json.Marshal(map[string]any{"settings": changed})))); err != nil {
		t.Fatal(err)
	}
	host.mu.Lock()
	host.resolver, host.events = "127.0.0.1", nil
	host.mu.Unlock()
	if _, err := s.Call("profiles.import", string(must(json.Marshal(map[string]any{"link": tunnelLink(t)})))); err != nil {
		t.Fatal(err)
	}
	ask("scan.start", "scan.start", map[string]any{"profile": "tunnel", "keep": true})
	host.awaitEvent(`"state":"done"`)
	host.mu.Lock()
	events = append([]string(nil), host.events...)
	host.mu.Unlock()
	for _, event := range events {
		var e struct {
			Scan *struct {
				State string `json:"state"`
			} `json:"scan"`
		}
		if json.Unmarshal([]byte(event), &e) == nil && e.Scan != nil && (e.Scan.State == "done" || answers["event, scan begins"] == nil) {
			answers["event, scan "+map[string]string{"done": "done", "searching": "begins"}[e.Scan.State]] = steady(t, event)
		}
	}
	for _, name := range []string{"event, scan begins", "event, scan done"} {
		if answers[name] == nil {
			t.Fatalf("the phone was not sent %q; it was sent %q", name, events)
		}
	}
	ask("scan.cancel", "scan.cancel", nil)

	// Connected over DNS, how its resolvers fare: with no health check,
	// and none of the user's own, the server and the one that does not
	// answer. What differs from run to run is given fixed values.
	changed.Health.Targets = nil
	changed.DNSTunnel = config.DNSTunnelSettings{}
	if _, err := s.Call("settings.put", string(must(json.Marshal(map[string]any{"settings": changed})))); err != nil {
		t.Fatal(err)
	}
	must(s.Call("engine.connect", `{"profile":"tunnel"}`))
	host.await("connected")
	var listed struct {
		Resolvers []map[string]any `json:"resolvers"`
	}
	if err := json.Unmarshal([]byte(must(s.Call("engine.resolvers", ""))), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Resolvers) != 2 {
		t.Fatalf("engine.resolvers listed %v", listed.Resolvers)
	}
	slices.SortFunc(listed.Resolvers, func(a, b map[string]any) int { return cmp.Compare(b["answered"].(float64), a["answered"].(float64)) })
	if listed.Resolvers[0]["answered"].(float64) == 0 || listed.Resolvers[1]["answered"].(float64) != 0 {
		t.Fatalf("engine.resolvers listed %v", listed.Resolvers)
	}
	for i, fixed := range []map[string]any{
		{"address": "192.0.2.53:53", "record": "txt", "rtt_ms": 12, "loss": 0.02, "share": 0.8, "rate": 8, "alive": true, "sent": 40, "answered": 39, "service": "192.0.2.53"},
		{"address": "192.0.2.54:53", "record": "aaaa", "rtt_ms": 0, "loss": 0.6, "share": 0.2, "rate": 8, "alive": false, "sent": 10, "answered": 0, "service": "192.0.2.54"},
	} {
		for key, value := range fixed {
			if _, ok := listed.Resolvers[i][key]; !ok && key != "rate" {
				t.Fatalf("engine.resolvers has no %q: %v", key, listed.Resolvers[i])
			}
			listed.Resolvers[i][key] = value
		}
	}
	answers["engine.resolvers"] = steady(t, string(must(json.Marshal(listed))))
	ask("engine.disconnect, over DNS", "engine.disconnect", nil)
	ask("profiles.delete, searched", "profiles.delete", map[string]any{"id": "tunnel"})

	got, err := json.MarshalIndent(answers, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile(answersFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(answersFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("what the engine answers is not what %s says, which is what apps are tested with.\n"+
			"Write it again with: go test ./mobile -run TestWhatTheAppReads -update\n"+
			"and say in the change that apps have to take the new file.\n\nnow:\n%s", answersFile, got)
	}
}

// cdnProfile is of a server with two ways through a CDN, whose operator set the
// names the second shows, how far they go, and where the form split cuts.
func cdnProfile(t *testing.T) config.Profile {
	t.Helper()
	var p config.Profile
	if err := json.Unmarshal([]byte(`{"schema":1,"id":"edge","name":"Edge","chains":[
		{"exit":{"type":"relay"},"session":{"type":"cdn","host":"cdn.example.test","path":"/x","server_key":"aa","fragment":false},"carrier":{"type":"direct"}},
		{"exit":{"type":"relay"},"session":{"type":"cdn","host":"cdn.example.test","path":"/x","server_key":"aa","hello":{"as":"decoy","names":["a.example.test","b.example.test"],"ttl":7,"split":3,"clean":["192.0.2.80"]}},"carrier":{"type":"direct"}}]}`), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// steady reads an answer and gives what differs from run to run a fixed
// value: times, the network's name, the versions of the program and the kernel, the counts, and a link,
// which is as long as its profile and packed as the library packs it.
func steady(t *testing.T, text string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("an answer that is not JSON: %s", text)
	}
	fixed := map[string]any{
		"since":          "2026-01-02T03:04:05Z",
		"link":           "novra://a-link",
		"time":           "2026-01-02T03:04:05.678Z",
		"network":        "192.0.2.0/24",
		"version":        "novra v0.0.0",
		"kernel":         "Linux 4.14.190",
		"streams_opened": 3,
		"streams_failed": 0,
		"bytes_sent":     1536,
		"bytes_received": 5242880,
		"resolver":       "192.0.2.53:53",
		"rtt_ms":         12,
		"latency_ms":     180,
		"jitter_ms":      14,
		"down_bps":       4200000,
		"up_bps":         1300000,
		"down_bytes":     4194304,
		"up_bytes":       1048576,
		"ms":             120,
		"made":           "2026-01-02T03:04:05Z",
		"fetched":        "2026-01-02T03:04:05Z",
		"decoys":         true,
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if _, found := v["resolver"]; found {
				if _, ok := v["service"]; ok {
					// A resolver found by a search, here at a port of
					// its own, is a service by that address and port.
					v["service"] = "192.0.2.53"
				}
			}
			if _, found := v["version"]; found {
				v["kernel"] = "" // which Linux alone says, where an app is tested
			}
			for key, value := range v {
				if to, ok := fixed[key]; ok && !(key == "network" && (value == "tcp" || value == "udp")) {
					// A routing decision's network is TCP or UDP, which
					// does not differ.
					v[key] = to
					continue
				}
				walk(value)
			}
		case []any:
			for _, value := range v {
				walk(value)
			}
		}
	}
	walk(v)
	return v
}

// tunnelLink starts a tunnel server for the test and returns the link of a
// profile, called tunnel, with two resolvers: one that does not answer,
// and the server itself.
func tunnelLink(t *testing.T) string {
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
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		server.Serve(ctx, server.Config{Zone: "t.example.com", PrivateKey: priv}, conn, ln)
		close(served)
	}()
	t.Cleanup(func() { cancel(); <-served; silent.Close() })
	p, err := server.ClientProfile(server.LinkOptions{
		Zone: "t.example.com", PublicKey: pub,
		Resolvers: []string{silent.LocalAddr().String(), conn.LocalAddr().String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	p.ID, p.Name = "tunnel", "tunnel"
	link, err := config.EncodeLink(p)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
