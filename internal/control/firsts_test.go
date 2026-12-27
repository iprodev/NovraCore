// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/internal/config"
)

// Packets written for the network: what is wrong with a text is said, and where; settings
// with one are not taken; and the ways that begin with them are said to have none, till the
// user writes some.
func TestPacketsWrittenForTheNetworkOverTheAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := start(t)
	c := s.client(t)
	check := func(packets ...string) (r FirstsResult) {
		t.Helper()
		if err := c.Call(ctx, MethodFirstsCheck, FirstsParams{Firsts: []firsts.Beginning{{Name: "one", Packets: packets}}}, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := check("<b 0d0a0d0a><t><r 24>", "<rd 3-9>"); r.Wrong != nil || r.Error != "" {
		t.Errorf("of a right one: %+v", r)
	}
	if r := check("<n>", "<b 0d0a> <q 4>"); r.Wrong == nil || *r.Wrong != (firsts.Error{What: firsts.WrongPart, Beginning: 1, Packet: 2, At: 11, Is: "q 4"}) || !strings.Contains(r.Error, "character 11") {
		t.Errorf("of a wrong one: %+v, %q", r.Wrong, r.Error)
	}

	var p config.Profile
	raw := `{"schema":1,"id":"own","name":"own","chains":[
		{"exit":{"type":"relay"},"session":{"type":"quic","server":"192.0.2.1:443","server_key":"aa"},"carrier":{"type":"direct"}},
		{"exit":{"type":"relay"},"session":{"type":"quic","server":"192.0.2.1:443","server_key":"aa","first":"own"},"carrier":{"type":"direct"}},
		{"exit":{"type":"relay"},"session":{"type":"xhttp","server":"192.0.2.1:8443","path":"/x","server_key":"aa","http3":true,"first":"own"},"carrier":{"type":"direct"}}]}`
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	if err := s.store.PutProfile(p, false); err != nil {
		t.Fatal(err)
	}
	list := func() ProfileSummary {
		t.Helper()
		var all []ProfileSummary
		if err := c.Call(ctx, MethodProfilesList, nil, &all); err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		return all[0]
	}
	if l := list(); !slices.Equal(l.Unwritten, []int{1, 2}) || !slices.Equal(l.Chains, []string{"relay > quic > direct", "relay > quic:own > direct", "relay > xhttp:h3-own > direct"}) {
		t.Errorf("with nothing written: %+v", l)
	}
	var settings config.Settings
	if err := c.Call(ctx, MethodSettingsGet, nil, &settings); err != nil {
		t.Fatal(err)
	}
	settings.Ways.Firsts = []firsts.Beginning{{Name: "one", Packets: []string{"<b 0>"}}}
	if err := c.Call(ctx, MethodSettingsPut, SettingsParams{Settings: settings}, nil); codeOf(err) != CodeInvalid || !strings.Contains(err.Error(), "beginning 1, packet 1, character 4") {
		t.Errorf("settings with a wrong text: %v", err)
	}
	settings.Ways.Firsts[0].Packets[0] = "<b 0a>"
	if err := c.Call(ctx, MethodSettingsPut, SettingsParams{Settings: settings}, nil); err != nil {
		t.Fatal(err)
	}
	if l := list(); len(l.Unwritten) != 0 {
		t.Errorf("with the user's own: %+v", l.Unwritten)
	}
}
