// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/session"
)

// What a panel says of a user's other servers: their devices count here
// too, the one past the number is cut (the newest of those here), a
// device of theirs coming from elsewhere is let in, the account says what
// they used everywhere; and it is forgotten when not said again.
func TestShared(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	b := newBook(func() time.Time { return now })
	ali, _ := NewUser("ali")
	ali.Devices, ali.Quota = 2, 30e9
	if err := b.set([]User{ali}, false); err != nil {
		t.Fatal(err)
	}
	key := publicOf(t, ali)
	come := func(device string) (*session.Pass, noise.Refusal) {
		t.Helper()
		p, r, _ := b.gate(key, session.Hello{Device: device, Way: session.Way{Kind: "tls", From: "198.51.100.7:4000"}})
		if p != nil {
			p.Attach(session.Way{Kind: "tls", From: "198.51.100.7:4000"})
		}
		return p, r
	}
	first, _ := come("aa")
	now = now.Add(time.Minute)
	second, _ := come("bb")
	now = now.Add(time.Minute)

	// One device of theirs is on another server: two may be on at once,
	// so the newest here goes.
	away := shortDevice("d:cc")
	res := b.setShared(SharedRequest{Users: map[string]Shared{
		"ali":     {UsedElsewhere: 5e9, Quota: 50e9, DevicesElsewhere: []string{away}},
		"nobody?": {},
	}})
	if res.Users != 1 || !slices.Equal(res.Unknown, []string{"nobody?"}) || len(res.Cut) != 1 || res.Cut[0].Device != shortDevice("d:bb") {
		t.Fatalf("result: %+v", res)
	}
	if isCut(first) || !isCut(second) {
		t.Fatalf("cut: first %v, second %v", isCut(first), isCut(second))
	}
	second.Done()
	if _, r := come("dd"); r != noise.TooManyDevices {
		t.Errorf("a third device: %v", r)
	}
	if p, r := come("cc"); r != noise.Admitted {
		t.Errorf("the device from the other server: %v", r)
	} else {
		p.Done()
	}
	if a, ok := b.accountOf(first); !ok || a.Down != 5e9 || a.Quota != 50e9 {
		t.Errorf("the account: %+v", a)
	}
	if v := b.shared()["ali"]; v.UsedElsewhere != 5e9 || !v.Until.Equal(now.Add(defaultSharedTTL*time.Second)) {
		t.Errorf("as shown: %+v", v)
	}

	// Not said again in time, it is forgotten.
	now = now.Add(defaultSharedTTL * time.Second)
	if p, r := come("ee"); r != noise.Admitted {
		t.Errorf("after it was forgotten: %v", r)
	} else {
		p.Done()
	}
	if a, _ := b.accountOf(first); a.Down != 0 || a.Quota != 30e9 {
		t.Errorf("the account after: %+v", a)
	}
	if len(b.shared()) != 0 {
		t.Errorf("still shown: %+v", b.shared())
	}

	// A request without a user forgets what was said of them.
	b.setShared(SharedRequest{Users: map[string]Shared{"ali": {Quota: 1}}})
	b.setShared(SharedRequest{Users: map[string]Shared{}})
	if len(b.shared()) != 0 {
		t.Error("not forgotten")
	}
}

func TestSharedRequestChecked(t *testing.T) {
	for _, req := range []SharedRequest{
		{TTL: -1},
		{TTL: maxSharedTTL + 1},
		{Users: map[string]Shared{"a": {UsedElsewhere: -1}}},
		{Users: map[string]Shared{"a": {DevicesElsewhere: []string{"not-hex"}}}},
	} {
		if req.check() == nil {
			t.Errorf("%+v was taken", req)
		}
	}
}
