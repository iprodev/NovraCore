// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/session"
)

func publicOf(t *testing.T, u User) []byte {
	t.Helper()
	k, _ := noise.ParseKey(u.Key)
	pub, _ := noise.PublicKey(k)
	return pub
}

func isCut(p *session.Pass) bool {
	select {
	case <-p.Cut:
		return true
	default:
		return false
	}
}

func TestTheBook(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	b := newBook(func() time.Time { return now })
	alice, _ := NewUser("alice")
	alice.Quota = 1000
	bob, _ := NewUser("bob")
	bob.Expires = "2026-12-11"
	carol, _ := NewUser("carol")
	carol.Disabled = true
	stranger, _ := NewUser("stranger")
	if err := b.set([]User{alice, bob, carol}, false); err != nil {
		t.Fatal(err)
	}

	want := func(user []byte, wantReason noise.Refusal, wantKnown bool) *session.Pass {
		t.Helper()
		p, r, known := b.gate(user, session.Hello{})
		if r != wantReason || known != wantKnown || (p != nil) != (wantKnown && wantReason == noise.Admitted) {
			t.Fatalf("gate: %v, %v, %v; want %v, %v", p != nil, r, known, wantReason, wantKnown)
		}
		return p
	}
	want(publicOf(t, stranger), 0, false)
	want(nil, 0, false) // no keyless clients
	want(publicOf(t, carol), noise.Disabled, true)

	// Alice's traffic is counted, and when her quota is used up her
	// sessions are ended and she is refused.
	a1 := want(publicOf(t, alice), noise.Admitted, true)
	a2 := want(publicOf(t, alice), noise.Admitted, true)
	if a, ok := b.accountOf(a1); !ok || a.Name != "alice" || a.Quota != 1000 || a.Hide != nil {
		t.Errorf("alice's account: %+v, %v", a, ok)
	}
	a1.Count(300, 0)
	a2.Count(0, 600)
	if isCut(a1) || isCut(a2) {
		t.Fatal("cut before the quota was used up")
	}
	a1.Count(100, 0)
	if !isCut(a1) || !isCut(a2) {
		t.Fatal("the sessions went on after the quota was used up")
	}
	want(publicOf(t, alice), noise.UsedUp, true)
	if u := b.usage()["alice"]; u.Up != 400 || u.Down != 600 || u.Sessions != 2 {
		t.Errorf("alice's usage: %+v", u)
	}
	a1.Done()
	a2.Done()
	if u := b.usage()["alice"]; u.Sessions != 0 {
		t.Errorf("sessions left after Done: %d", u.Sessions)
	}

	// Bob's time runs out at the end of 11 December.
	b1 := want(publicOf(t, bob), noise.Admitted, true)
	now = time.Date(2026, 12, 11, 23, 59, 0, 0, time.UTC)
	b.expire()
	if isCut(b1) {
		t.Fatal("cut before his time ran out")
	}
	now = time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	b.expire()
	if !isCut(b1) {
		t.Fatal("his session went on after his time ran out")
	}
	want(publicOf(t, bob), noise.Expired, true)

	// A new set keeps what was used; raising alice's quota lets her in,
	// giving bob a new key ends sessions on the old one, and removing a
	// user ends theirs.
	alice.Quota = 5000
	bob.Expires = ""
	newBob, _ := NewUser("bob")
	bob.Key = newBob.Key
	carol.Disabled = false
	want(publicOf(t, carol), noise.Disabled, true)
	if err := b.set([]User{alice, bob, carol}, true); err != nil {
		t.Fatal(err)
	}
	a3 := want(publicOf(t, alice), noise.Admitted, true)
	if u := b.usage()["alice"]; u.Up != 400 || u.Down != 600 {
		t.Errorf("what alice used was not kept: %+v", u)
	}
	b2 := want(publicOf(t, bob), noise.Admitted, true)
	k := want(nil, noise.Admitted, true) // keyless clients now let in
	k.Count(10, 20)
	if _, ok := b.accountOf(k); ok {
		t.Error("keyless clients were given an account")
	}
	newerBob, _ := NewUser("bob")
	bob.Key = newerBob.Key
	if err := b.set([]User{alice, bob}, false); err != nil {
		t.Fatal(err)
	}
	if !isCut(b2) {
		t.Error("a session on bob's old key went on")
	}
	if !isCut(k) {
		t.Error("a keyless session went on after keyless clients were turned away")
	}
	if isCut(a3) {
		t.Error("alice was cut though nothing changed for her")
	}
	want(publicOf(t, carol), 0, false)

	// What was used is kept in the state file, and read back.
	path := filepath.Join(t.TempDir(), "state.json")
	if err := b.save(path); err != nil {
		t.Fatal(err)
	}
	b2nd := newBook(func() time.Time { return now })
	if err := b2nd.set([]User{alice, bob}, false); err != nil {
		t.Fatal(err)
	}
	if err := b2nd.load(path); err != nil {
		t.Fatal(err)
	}
	if u := b2nd.usage(); u["alice"].Up != 400 || u["alice"].Down != 600 || u[KeylessName].Up != 10 {
		t.Errorf("read back: %+v", u)
	}
	if !b2nd.reset("alice") || b2nd.usage()["alice"].Up != 0 {
		t.Error("reset did not set alice back to nothing")
	}
	if err := b2nd.load(filepath.Join(t.TempDir(), "none.json")); err != nil {
		t.Errorf("a state file not there yet: %v", err)
	}
}

// A user may have so many devices connected at once: one more is turned
// away, told why; a device already connected comes in again; a device
// whose ways are gone counts for a while, then not. Clients that name no
// device are told apart by their address.
func TestDevices(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	b := newBook(func() time.Time { return now })
	ali, _ := NewUser("ali")
	ali.Devices = 2
	if err := b.set([]User{ali}, false); err != nil {
		t.Fatal(err)
	}
	key := publicOf(t, ali)
	come := func(device, from string, want noise.Refusal) *session.Pass {
		t.Helper()
		p, r, known := b.gate(key, session.Hello{Device: device, Way: session.Way{Kind: "tls", From: from}})
		if !known || r != want {
			t.Fatalf("device %q from %q: %v, want %v", device, from, r, want)
		}
		return p
	}
	phone := come("aa", "198.51.100.1:4000", noise.Admitted)
	offPhone := phone.Attach(session.Way{Kind: "tls", From: "198.51.100.1:4000"})
	quic := phone.Attach(session.Way{Kind: "quic", From: "198.51.100.1:4001"})
	laptop := come("bb", "203.0.113.9:5000", noise.Admitted)
	offLaptop := laptop.Attach(session.Way{Kind: "ssh", From: "203.0.113.9:5000"})
	come("cc", "192.0.2.7:1", noise.TooManyDevices)
	again := come("aa", "198.51.100.2:4000", noise.Admitted) // the phone, another way
	again.Done()

	on := b.online()["ali"]
	if len(on) != 2 || on[0].Device == on[1].Device {
		t.Fatalf("online: %+v", on)
	}
	// Which comes first, of two that came at the same moment, is the
	// order of their names: the phone is the one from its address.
	got := on[0]
	if len(got.From) != 1 || got.From[0] != "198.51.100.1" {
		got = on[1]
	}
	if len(got.Ways) != 2 || got.Ways[0] != "quic" || got.Ways[1] != "tls" || len(got.From) != 1 || got.From[0] != "198.51.100.1" {
		t.Errorf("the phone online: %+v", got)
	}

	// The laptop's way is lost: for a while it still counts.
	offLaptop()
	come("cc", "192.0.2.7:1", noise.TooManyDevices)
	if len(b.online()["ali"]) != 1 {
		t.Errorf("a device with no way is not online")
	}
	now = now.Add(stillHere + time.Second)
	third := come("cc", "192.0.2.7:1", noise.Admitted)
	third.Attach(session.Way{Kind: "tls", From: "192.0.2.7:1"})
	laptop.Done()

	// Clients that name no device: one per address.
	offPhone()
	quic()
	phone.Done()
	third.Done()
	old := come("", "198.51.100.50:1", noise.Admitted)
	old.Attach(session.Way{Kind: "tls", From: "198.51.100.50:1"})
	come("", "198.51.100.50:2", noise.Admitted).Done() // the same address
	second := come("", "198.51.100.60:1", noise.Admitted)
	second.Attach(session.Way{Kind: "tls", From: "198.51.100.60:1"})
	come("", "198.51.100.70:1", noise.TooManyDevices)

	// No limit: anyone of the user's.
	ali.Devices = 0
	b.set([]User{ali}, false)
	come("dd", "192.0.2.8:1", noise.Admitted)
}

// What an account hides from its user's app, the app is told it does, and
// is not told.
func TestTheAccountHidesWhatIsLeft(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	b := newBook(func() time.Time { return now })
	alice, _ := NewUser("alice")
	alice.Quota, alice.Expires = 1000, "2027-01-10"
	if err := b.set([]User{alice}, false); err != nil {
		t.Fatal(err)
	}
	p, _, _ := b.gate(publicOf(t, alice), session.Hello{})
	p.Count(100, 200)
	for _, tc := range []struct {
		hide []string
		want relay.Account
	}{
		{nil, relay.Account{Name: "alice", Up: 100, Down: 200, Quota: 1000, Expires: time.Date(2027, 1, 11, 0, 0, 0, 0, time.UTC)}},
		{[]string{"volume"}, relay.Account{Name: "alice", Expires: time.Date(2027, 1, 11, 0, 0, 0, 0, time.UTC), Hide: []string{"volume"}}},
		{[]string{"days"}, relay.Account{Name: "alice", Up: 100, Down: 200, Quota: 1000, Hide: []string{"days"}}},
		{[]string{"volume", "days"}, relay.Account{Name: "alice", Hide: []string{"volume", "days"}}},
	} {
		alice.Hide = tc.hide
		if err := b.set([]User{alice}, false); err != nil {
			t.Fatal(err)
		}
		got, ok := b.accountOf(p)
		if !ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("hiding %v: %+v", tc.hide, got)
		}
	}
}

// A device the user's devices are blocked of is turned away, told why,
// and its sessions end; the others come in. When each user was last
// online is kept across a restart.
func TestBlockedDevicesAndLastOnline(t *testing.T) {
	now := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	b := newBook(func() time.Time { return now })
	ali, _ := NewUser("ali")
	if err := b.set([]User{ali}, false); err != nil {
		t.Fatal(err)
	}
	key := publicOf(t, ali)
	come := func(device string, want noise.Refusal) *session.Pass {
		t.Helper()
		p, r, known := b.gate(key, session.Hello{Device: device, Way: session.Way{Kind: "tls", From: "198.51.100.1:4000"}})
		if !known || r != want {
			t.Fatalf("device %q: %v, want %v", device, r, want)
		}
		return p
	}
	if !b.lastOnline("ali").IsZero() {
		t.Fatal("online before ever connecting")
	}
	phone := come("aa", noise.Admitted)
	off := phone.Attach(session.Way{Kind: "tls", From: "198.51.100.1:4000"})
	if got := b.lastOnline("ali"); !got.Equal(now) {
		t.Errorf("last online while connected: %v", got)
	}
	short := b.online()["ali"][0].Device

	// Blocked: its session ends, it may not come again; another may.
	ali.Blocked = []string{short}
	if err := b.set([]User{ali}, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-phone.Cut:
	default:
		t.Fatal("the blocked device's session goes on")
	}
	now = now.Add(time.Minute)
	off()
	come("aa", noise.DeviceBlocked)
	come("bb", noise.Admitted).Done()

	// Last online, kept in the state file.
	if got := b.lastOnline("ali"); !got.Equal(now) {
		t.Errorf("last online: %v, want %v", got, now)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := b.save(path); err != nil {
		t.Fatal(err)
	}
	b2 := newBook(func() time.Time { return now.Add(time.Hour) })
	b2.set([]User{ali}, false)
	if err := b2.load(path); err != nil {
		t.Fatal(err)
	}
	if got := b2.lastOnline("ali"); !got.Equal(now) {
		t.Errorf("last online after a restart: %v, want %v", got, now)
	}

	// Unblocked, it comes in again.
	ali.Blocked = nil
	b.set([]User{ali}, false)
	come("aa", noise.Admitted).Done()
	if _, err := checkBlocked([]string{"not-hex!"}); err == nil {
		t.Error("a blocked device that is no short name")
	}
}

// A user is sent the bytes of a fill request at most fillsPerHour times
// in an hour.
func TestFillsPerHour(t *testing.T) {
	s := &Server{}
	now := time.Unix(1e9, 0)
	for i := range fillsPerHour {
		if !s.mayFill("alice", now.Add(time.Duration(i)*time.Minute)) {
			t.Fatalf("fill %d of the hour refused", i+1)
		}
	}
	if s.mayFill("alice", now.Add(10*time.Minute)) {
		t.Error("a fill beyond fillsPerHour in the hour was allowed")
	}
	if !s.mayFill("bob", now.Add(10*time.Minute)) {
		t.Error("another user's fill was refused for alice's")
	}
	if !s.mayFill("alice", now.Add(time.Hour+time.Minute)) {
		t.Error("an hour on, a fill was refused")
	}
}
