// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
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
