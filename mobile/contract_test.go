// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package mobile

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"testing"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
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
	registry := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exits.Spec()} {
		if err := registry.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	host := &phone{t: t, apps: apps}
	s, err := start(t.TempDir(), host, registry)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	answers := map[string]any{}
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
	changed := settings()
	changed.ConnectOnStart = "home"
	changed.Routing.Direct = []string{"iran"}
	changed.Health.Targets = []string{"health.test:443"}
	changed.TUN.DNS = []string{"tcp://198.51.100.99"}
	ask("settings.put", "settings.put", map[string]any{"settings": changed})
	ask("settings.get", "settings.get", nil)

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
				State string `json:"state"`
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
		case e.Log != nil && e.Log.Message == "connected":
			answers["event, log"] = steady(t, event)
		}
	}
	for _, name := range []string{"event, connected", "event, log"} {
		if answers[name] == nil {
			t.Fatalf("the phone was not sent %q; it was sent %q", name, events)
		}
	}
	ask("engine.disconnect", "engine.disconnect", nil)
	ask("profiles.delete", "profiles.delete", map[string]any{"id": "home"})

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

// steady reads an answer and gives what differs from run to run a fixed
// value: times, the network's name, the program's version, the counts, and a link,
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
		"streams_opened": 3,
		"streams_failed": 0,
		"bytes_sent":     1536,
		"bytes_received": 5242880,
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for key, value := range v {
				if to, ok := fixed[key]; ok {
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
