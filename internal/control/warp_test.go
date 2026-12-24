// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/warp/places"
)

// warp.now: what WARP is looked for with, what of it the user set, from the moment
// they do, and what comes with Novra. What cannot be used is refused.
func TestWhatWARPIsLookedForWithOverTheAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := start(t).client(t)
	now := func() (v WARPView) {
		t.Helper()
		if err := c.Call(ctx, MethodWARPNow, nil, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	first := places.Initial()
	if v := now(); !slices.Equal(v.Names, first.Names) || v.From["names"] != places.Builtin || !slices.Equal(v.Initial.HTTP3.Ports, first.HTTP3.Ports) || v.Fill != first.Fill {
		t.Errorf("with nothing set: %+v", v)
	}
	var settings config.Settings
	if err := c.Call(ctx, MethodSettingsGet, nil, &settings); err != nil {
		t.Fatal(err)
	}
	settings.WARP = places.Lists{Names: []string{"mine.example.test"}, HTTP2: places.Places{Ports: []int{8443}}}
	if err := c.Call(ctx, MethodSettingsPut, SettingsParams{Settings: settings}, nil); err != nil {
		t.Fatal(err)
	}
	v := now()
	if !slices.Equal(v.Names, []string{"mine.example.test"}) || v.From["names"] != places.User || !slices.Equal(v.HTTP2.Ports, []int{8443}) || v.From["http2.ports"] != places.User ||
		!slices.Equal(v.HTTP2.Addresses, first.HTTP2.Addresses) || v.From["http2.addresses"] != places.Builtin || !slices.Equal(v.Initial.Names, first.Names) {
		t.Errorf("with the user's own: %+v", v)
	}
	for _, bad := range []places.Lists{{Names: []string{"no name"}}, {HTTP3: places.Places{Ports: []int{0}}}, {Fill: "x"}} {
		settings.WARP = bad
		if err := c.Call(ctx, MethodSettingsPut, SettingsParams{Settings: settings}, nil); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
	settings.WARP = places.Lists{}
	if err := c.Call(ctx, MethodSettingsPut, SettingsParams{Settings: settings}, nil); err != nil {
		t.Fatal(err)
	}
	if v := now(); v.From["names"] != places.Builtin || !slices.Equal(v.Names, first.Names) {
		t.Errorf("taken back: %+v", v)
	}
}
