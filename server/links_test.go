// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"testing"

	"github.com/iprodev/novracore/internal/config"
)

// The links of one user on two servers, joined: every way of both, in
// order, under the name given; and the result connects through either.
func TestJoinLinks(t *testing.T) {
	a := startServer(t, func(f *File) { f.Inbounds = f.Inbounds[:1] })
	b := startServer(t, func(f *File) { f.Inbounds = f.Inbounds[:1] })
	// One key on both, as a panel gives its customer.
	alice := a.File().Users[0]
	if _, err := b.call("PATCH", "/api/users/alice", ChangeUserRequest{Key: alice.Key}, nil); err != nil {
		t.Fatal(err)
	}
	la, _ := a.UserLink("alice")
	lb, _ := b.UserLink("alice")
	joined, err := JoinLinks("Novra (alice)", la, lb)
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(joined)
	if err != nil {
		t.Fatal(err)
	}
	pa, _ := config.DecodeLink(la)
	pb, _ := config.DecodeLink(lb)
	if p.Name != "Novra (alice)" || p.ID != "novra--alice" || len(p.Chains) != len(pa.Chains)+len(pb.Chains) {
		t.Fatalf("joined: %s %s %d chains", p.Name, p.ID, len(p.Chains))
	}
	for i, at := range []int{0, len(pa.Chains)} {
		ch, err := connect(t, joined, at)
		if err != nil {
			t.Fatalf("server %d through the joined link: %v", i+1, err)
		}
		ch.Close()
	}
	if _, err := JoinLinks("x"); err == nil {
		t.Error("nothing joined")
	}
	if _, err := JoinLinks("x", "novra://nonsense"); err == nil {
		t.Error("a link that is none")
	}
}
