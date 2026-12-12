// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"fmt"
	"sync"
	"testing"
)

// Changes made at the same moment, as a panel's count beside its owner's
// hand, are made one on the other: none is lost from the file or the
// server.
func TestChangesAtOnceAreAllKept(t *testing.T) {
	ts := startServer(t, nil)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			if _, err := ts.AddUser(NewUserRequest{Name: fmt.Sprintf("u%d", i)}); err != nil {
				t.Error(err)
			}
		})
		wg.Go(func() {
			q := Bytes(1e9 + int64(i))
			if _, err := ts.ChangeUser("alice", ChangeUserRequest{Quota: &q}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	f, err := ReadFile(ts.path)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Users) != 41 || len(ts.Users()) != 41 {
		t.Errorf("40 users added beside alice: %d in the file, %d in the server", len(f.Users), len(ts.Users()))
	}
}

// A user's public key is the same from the cache as worked out.
func TestPublicKeyOnce(t *testing.T) {
	u, _ := NewUser("bob")
	a, err := publicKeyOf(u.Key)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := publicKeyOf(u.Key)
	if a != b || string(a[:]) != string(publicOf(t, u)) {
		t.Error("the key worked out once is not the user's")
	}
	if _, err := publicKeyOf("not a key"); err == nil {
		t.Error("a key that is not one was taken")
	}
}
