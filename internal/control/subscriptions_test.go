// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/testpeer"
)

// A subscription: a page, over HTTPS with a certificate of its own pinned
// in its address, gives a profile's link and the account; imported once,
// it is stored with where it came from, imported again it takes the same
// place, and fetched again it brings the new link, with what was turned
// off still off.
func TestSubscriptions(t *testing.T) {
	ctx := context.Background()
	s := start(t)
	c := s.client(t)

	first := testpeer.ExitsProfile("novra-c1", "a", "b")
	first.Name = "ali"
	second := testpeer.ExitsProfile("novra-c1", "a", "b", "c")
	second.Name = "ali"
	var serving atomic.Pointer[config.Profile]
	serving.Store(&first)
	page := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "text/plain" {
			t.Errorf("asked with Accept %q", r.Header.Get("Accept"))
		}
		link, err := config.EncodeLink(*serving.Load())
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Subscription-Userinfo", "upload=10; download=20; total=1000; expire=1893456000")
		w.Header().Set("Profile-Update-Interval", "6")
		fmt.Fprintln(w, link)
	}))
	defer page.Close()
	sum := sha256.Sum256(page.Certificate().Raw)
	url := page.URL + "/sub/token#pin=" + hex.EncodeToString(sum[:])

	// Not pinned, the certificate is no browser's: refused.
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{URL: page.URL + "/sub/token"}, nil); err == nil {
		t.Fatal("a certificate no one vouches for was taken")
	}
	// Another pin: refused.
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{URL: page.URL + "/sub/token#pin=" + hex.EncodeToString(make([]byte, 32))}, nil); err == nil {
		t.Fatal("a certificate that is not the one pinned was taken")
	}

	var got ImportResult
	for range 2 {
		if err := c.Call(ctx, MethodProfilesImport, ImportParams{URL: url}, &got); err != nil || got.ID != "novra-c1" {
			t.Fatalf("import: %+v, %v", got, err)
		}
	}
	var list []ProfileSummary
	if err := c.Call(ctx, MethodProfilesList, nil, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Subscription == nil {
		t.Fatalf("the profiles: %+v", list)
	}
	sub := list[0].Subscription
	if sub.URL != url || sub.Up != 10 || sub.Down != 20 || sub.Total != 1000 || !sub.Expires.Equal(time.Unix(1893456000, 0)) || sub.Fetched.IsZero() {
		t.Errorf("the subscription: %+v", sub)
	}

	// The first way turned off, then the page gives a new link.
	p, err := s.store.Profile("novra-c1")
	if err != nil {
		t.Fatal(err)
	}
	p.Chains[0].Off = true
	if err := s.store.PutProfile(p, true); err != nil {
		t.Fatal(err)
	}
	var r RefreshResult
	if err := c.Call(ctx, MethodProfilesRefresh, IDParams{ID: "novra-c1"}, &r); err != nil || r.Changed {
		t.Fatalf("refreshed, the same: %+v, %v", r, err)
	}
	serving.Store(&second)
	if err := c.Call(ctx, MethodProfilesRefresh, IDParams{ID: "novra-c1"}, &r); err != nil || !r.Changed {
		t.Fatalf("refreshed, a new link: %+v, %v", r, err)
	}
	p, err = s.store.Profile("novra-c1")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Chains) != 3 || !p.Chains[0].Off || p.Chains[1].Off {
		t.Errorf("the new profile: %d chains, off %v %v", len(p.Chains), p.Chains[0].Off, p.Chains[1].Off)
	}

	// A profile without one, and one taken away with its profile.
	if err := c.Call(ctx, MethodProfilesRefresh, IDParams{ID: "other"}, nil); codeOf(err) != CodeInvalid {
		t.Errorf("refreshing what has no subscription: %v", err)
	}
	if err := c.Call(ctx, MethodProfilesDelete, IDParams{ID: "novra-c1"}, nil); err != nil {
		t.Fatal(err)
	}
	if subs := s.store.Subscriptions(); len(subs) != 0 {
		t.Errorf("the subscriptions left: %+v", subs)
	}
}
