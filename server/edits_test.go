// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"fmt"
	"os"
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

// A batch makes each change it can, says why of each it cannot, and
// writes the file once; through the API it may hold thousands.
func TestBatch(t *testing.T) {
	ts := startServer(t, nil)
	bob, _ := NewUser("bob")
	alice, _ := ts.File().User("alice")
	q := Bytes(5e9)
	var out struct {
		Results []BatchResult `json:"results"`
	}
	req := BatchRequest{
		Add: []NewUserRequest{
			{Name: "bob", Key: bob.Key, Quota: 1e9, Days: 30, Devices: 2},
			{Name: "alice"},                 // there already
			{Name: "eve", Key: alice.Key},   // alice's key
			{Name: "carol", Key: "not hex"}, // no key
			{Name: "dave"},
		},
		Change: []BatchChange{
			{Name: "alice", ChangeUserRequest: ChangeUserRequest{Quota: &q}},
			{Name: "nobody", ChangeUserRequest: ChangeUserRequest{Quota: &q}},
		},
		Delete: []string{"dave", "nobody"},
	}
	if _, err := ts.call("POST", "/api/users/batch", req, &out); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range out.Results {
		got = append(got, fmt.Sprintf("%s %s %v", r.Op, r.Name, r.OK))
	}
	want := []string{"add bob true", "add alice false", "add eve false", "add carol false", "add dave true",
		"change alice true", "change nobody false", "delete dave true", "delete nobody false"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("results:\n%v\nwant\n%v", got, want)
	}
	if u := out.Results[0].User; u == nil || u.Quota != 1e9 || u.Devices != 2 || u.Expires == "" {
		t.Errorf("bob as made: %+v", u)
	}
	if out.Results[5].User == nil || out.Results[5].User.Quota != 5e9 {
		t.Errorf("alice as changed: %+v", out.Results[5].User)
	}
	f, err := ReadFile(ts.path)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, u := range f.Users {
		names = append(names, u.Name)
	}
	if fmt.Sprint(names) != "[alice bob]" {
		t.Errorf("the file has %v", names)
	}
	if u, _ := f.User("bob"); u.Key != bob.Key {
		t.Error("bob's key is not the one given")
	}

	// Two thousand at once, well past what one request held before.
	var many BatchRequest
	for i := range 2000 {
		u, _ := NewUser(fmt.Sprintf("c%d", i))
		many.Add = append(many.Add, NewUserRequest{Name: u.Name, Key: u.Key, Quota: 50e9, Days: 30, Devices: 2, Note: "NovraPanel"})
	}
	if _, err := ts.call("POST", "/api/users/batch", many, &out); err != nil {
		t.Fatal(err)
	}
	if len(ts.Users()) != 2002 {
		t.Errorf("%d users after two thousand were added", len(ts.Users()))
	}
	// Nothing that can be made: the file is left as it is.
	before, _ := os.Stat(ts.path)
	if _, err := ts.call("POST", "/api/users/batch", BatchRequest{Delete: []string{"nobody"}}, &out); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(ts.path); !after.ModTime().Equal(before.ModTime()) || out.Results[0].OK {
		t.Error("a batch of nothing wrote the file")
	}
}
