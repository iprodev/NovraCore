// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"encoding/json"
	"slices"
	"testing"
)

// The servers a profile's ways reach, each once, as a person knows them.
func TestServers(t *testing.T) {
	stage := func(typ string, opts map[string]any) Stage {
		opts["type"] = typ
		raw, _ := json.Marshal(opts)
		return Stage{Type: typ, Options: raw}
	}
	ptr := func(s Stage) *Stage { return &s }
	relay := stage("relay", map[string]any{})
	direct := stage("direct", map[string]any{})
	p := Profile{Chains: []Chain{
		{Exit: relay, Session: ptr(stage("tls", map[string]any{"server": "de.example.com:443"})), Carrier: direct},
		{Exit: relay, Session: ptr(stage("quic", map[string]any{"server": "de.example.com:8443"})), Carrier: direct},
		{Exit: relay, Session: ptr(stage("reality", map[string]any{"server": "[2001:db8::1]:443"})), Carrier: direct},
		{Exit: relay, Session: ptr(stage("cdn", map[string]any{"server": "104.16.1.1:443", "host": "cdn.example.org"})), Carrier: direct},
		{Exit: relay, Session: ptr(stage("noise-kcp", map[string]any{})), Wire: ptr(stage("dns", map[string]any{"zone": "t.example.com."})), Carrier: stage("dns", map[string]any{})},
		{Exit: stage("warp-wg", map[string]any{}), Carrier: direct},
	}}
	want := []string{"de.example.com", "2001:db8::1", "cdn.example.org", "t.example.com"}
	if got := p.Servers(); !slices.Equal(got, want) {
		t.Errorf("servers %q, want %q", got, want)
	}
}
