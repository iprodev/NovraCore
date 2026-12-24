// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/hellos"
	"github.com/iprodev/novracore/internal/testpeer"
)

// cdn.scan: what it is asked is checked, and the settings keep the user's
// own addresses of the CDN.
func TestTheCDNOverTheAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := start(t)
	c := s.client(t)
	p := testpeer.ExitsProfile("plain", "a")
	if err := s.store.PutProfile(p, false); err != nil {
		t.Fatal(err)
	}
	cases := map[string]CDNScanParams{
		"no way through a CDN": {Profile: "plain"},
		"too many tries":       {Profile: "plain", Tries: 5000},
		"too many checked":     {Profile: "plain", Want: 33},
	}
	for name, params := range cases {
		if err := c.Call(ctx, MethodCDNScan, params, nil); codeOf(err) != CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := c.Call(ctx, MethodCDNScan, CDNScanParams{Profile: "nobody"}, nil); err == nil {
		t.Error("a profile there is not")
	}
	if err := c.Call(ctx, MethodCDNCancel, nil, nil); err != nil {
		t.Errorf("cancel with none running: %v", err)
	}

	var settings config.Settings
	if err := c.Call(ctx, MethodSettingsGet, nil, &settings); err != nil {
		t.Fatal(err)
	}
	settings.CDN.Addresses = []string{"104.16.1.2", "172.64.3.4:8443", "2606:4700::1"}
	if err := c.Call(ctx, MethodSettingsPut, SettingsParams{Settings: settings}, nil); err != nil {
		t.Fatal(err)
	}
	settings.CDN.Addresses = []string{"cdn.example.org"}
	if err := c.Call(ctx, MethodSettingsPut, SettingsParams{Settings: settings}, nil); err == nil {
		t.Error("a name among the addresses of the CDN")
	}
	if err := c.Call(ctx, MethodSettingsGet, nil, &settings); err != nil || len(settings.CDN.Addresses) != 3 {
		t.Errorf("the addresses kept: %v %v", settings.CDN.Addresses, err)
	}
	s.srv.keepCDN([]string{"188.114.97.1", "104.16.1.2"})
	if err := c.Call(ctx, MethodSettingsGet, nil, &settings); err != nil {
		t.Fatal(err)
	}
	want := []string{"188.114.97.1", "104.16.1.2", "172.64.3.4:8443", "2606:4700::1"}
	if len(settings.CDN.Addresses) != len(want) {
		t.Fatalf("after a search: %v", settings.CDN.Addresses)
	}
	for i := range want {
		if settings.CDN.Addresses[i] != want[i] {
			t.Fatalf("after a search: %v", settings.CDN.Addresses)
		}
	}
}

// cdn.now: what holds of a profile's ways through a CDN, what of it its server
// gives and what the user set, and what comes with Novra.
func TestWhatHoldsOfACDNOverTheAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := start(t)
	c := s.client(t)
	var p config.Profile
	raw := `{"schema":1,"id":"cdn","name":"cdn","chains":[
		{"exit":{"type":"relay"},"session":{"type":"cdn","host":"cdn.example.test","path":"/x","server_key":"aa","fragment":false},"carrier":{"type":"direct"}},
		{"exit":{"type":"relay"},"session":{"type":"cdn","host":"cdn.example.test","path":"/x","server_key":"aa","hello":{"as":"decoy","names":["a.example.test"],"ttl":7}},"carrier":{"type":"direct"}}]}`
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	for _, p := range []config.Profile{p, testpeer.ExitsProfile("plain", "a")} {
		if err := s.store.PutProfile(p, false); err != nil {
			t.Fatal(err)
		}
	}
	now := func(id string) (v CDNView) {
		t.Helper()
		if err := c.Call(ctx, MethodCDNNow, IDParams{ID: id}, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := now("plain"); len(v.Servers) != 0 || !slices.Equal(v.Initial.Names, hellos.Initial().Names) {
		t.Errorf("a profile with no way through a CDN: %+v", v)
	}
	v := now("cdn")
	if len(v.Servers) != 1 {
		t.Fatalf("the servers: %+v", v)
	}
	if sv := v.Servers[0]; sv.Host != "cdn.example.test" || !slices.Equal(sv.Names, []string{"a.example.test"}) || sv.Shown != "a.example.test" || sv.NamesFrom != hellos.Panel ||
		sv.TTL != 7 || sv.TTLFrom != hellos.Panel || sv.FormsFrom != hellos.Builtin || !slices.Equal(sv.Forms, hellos.Initial().Forms) || sv.Stops {
		t.Errorf("as its server gives it: %+v", sv)
	}
	var settings config.Settings
	if err := c.Call(ctx, MethodSettingsGet, nil, &settings); err != nil || !settings.Subscriptions.OnOpen {
		t.Fatalf("%v, subscriptions fetched on opening: %v", err, settings.Subscriptions.OnOpen)
	}
	settings.CDN.Names, settings.CDN.Forms = []string{"mine.example.test"}, []string{"oob", "whole"}
	settings.Subscriptions.OnOpen = false
	if err := c.Call(ctx, MethodSettingsPut, SettingsParams{Settings: settings}, nil); err != nil {
		t.Fatal(err)
	}
	if sv := now("cdn").Servers[0]; sv.Shown != "mine.example.test" || sv.NamesFrom != hellos.User || sv.TTL != 7 || sv.TTLFrom != hellos.Panel || sv.FormsFrom != hellos.User || !slices.Equal(sv.Forms, []string{"oob", "whole"}) {
		t.Errorf("with the user's own: %+v", sv)
	}
	if err := c.Call(ctx, MethodSettingsGet, nil, &settings); err != nil || settings.Subscriptions.OnOpen {
		t.Errorf("%v: told not to fetch subscriptions on opening, it is forgotten", err)
	}
	for _, bad := range []config.CDNSettings{{Names: []string{"no name"}}, {TTL: 65}, {Forms: []string{"half"}}} {
		settings.CDN = bad
		if err := c.Call(ctx, MethodSettingsPut, SettingsParams{Settings: settings}, nil); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
}
