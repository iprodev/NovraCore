// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/noise"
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
		p, r, known := b.gate(user)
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
	if a, ok := b.accountOf(a1); !ok || a.Name != "alice" || a.Quota != 1000 {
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
