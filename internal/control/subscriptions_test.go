// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/store"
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

// A page that gives several links: each a profile, all under the page's
// title; fetched again, one it gives again keeps its place (and its ways
// turned off), one it no longer gives is taken away, a new one is added.
// How often it is fetched again is the user's to say, for all of them.
func TestSubscriptionOfSeveral(t *testing.T) {
	ctx := context.Background()
	s := start(t)
	c := s.client(t)

	all := testpeer.ExitsProfile("novra-c1", "a", "b")
	all.Name = "ali"
	de := testpeer.ExitsProfile("novra-c1-de", "a", "d")
	de.Name = "Frankfurt"
	se := testpeer.ExitsProfile("novra-c1-se", "b")
	se.Name = "Stockholm"
	nl := testpeer.ExitsProfile("novra-c1-nl", "c")
	nl.Name = "Amsterdam"
	var serving atomic.Pointer[[]config.Profile]
	first := []config.Profile{all, de, se}
	serving.Store(&first)
	title := "base64:" + base64.StdEncoding.EncodeToString([]byte("نورا VPN"))
	var agent atomic.Value
	page := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent.Store(r.UserAgent())
		w.Header().Set("Support-Url", "https://t.me/novra_support")
		w.Header().Set("Announce", "base64:"+base64.StdEncoding.EncodeToString([]byte("سرور آلمان امشب\x07 به‌روز می‌شود.\nممنون")))
		w.Header().Set("Profile-Update-Interval", "12")
		w.Header().Set("Profile-Title", title)
		w.Header().Set("Novra-Customer", "base64:"+base64.StdEncoding.EncodeToString([]byte("علی")))
		fmt.Fprintln(w, "# a comment, and a line that is no link")
		for _, p := range *serving.Load() {
			link, err := config.EncodeLink(p)
			if err != nil {
				t.Error(err)
			}
			fmt.Fprintln(w, link)
		}
	}))
	defer page.Close()
	sum := sha256.Sum256(page.Certificate().Raw)
	url := page.URL + "/sub/token#pin=" + hex.EncodeToString(sum[:])

	var got ImportResult
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{URL: url}, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "novra-c1" || len(got.IDs) != 3 || got.IDs[1] != "novra-c1-de" || got.IDs[2] != "novra-c1-se" {
		t.Fatalf("imported: %+v", got)
	}
	list := func() map[string]ProfileSummary {
		t.Helper()
		var l []ProfileSummary
		if err := c.Call(ctx, MethodProfilesList, nil, &l); err != nil {
			t.Fatal(err)
		}
		out := map[string]ProfileSummary{}
		for _, p := range l {
			out[p.ID] = p
		}
		return out
	}
	l := list()
	if len(l) != 3 {
		t.Fatalf("the profiles: %+v", l)
	}
	if a, _ := agent.Load().(string); a != "Novra/9.9.9 (test)" {
		t.Errorf("the page was fetched as %q", a)
	}
	for _, p := range l {
		if sub := p.Subscription; sub == nil || sub.Support != "https://t.me/novra_support" || sub.Announce != "سرور آلمان امشب به‌روز می‌شود.\nممنون" {
			t.Errorf("%s: its support and announcement: %+v", p.ID, sub)
		}
		if p.Subscription == nil || p.Subscription.Title != "نورا VPN" || p.Subscription.Customer != "علی" || p.Subscription.EveryHours != 12 || p.Subscription.Hours != 0 {
			t.Errorf("%s's subscription: %+v", p.ID, p.Subscription)
		}
	}

	// Every 3 hours, as the user asks; never; a choice out of bounds.
	hours := func(n int) *int { return &n }
	if err := c.Call(ctx, MethodSubscriptionsSet, SubscriptionParams{URL: url, Hours: hours(3)}, nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range list() {
		if p.Subscription.Hours != 3 {
			t.Errorf("%s: hours %d, want 3", p.ID, p.Subscription.Hours)
		}
	}
	if err := c.Call(ctx, MethodSubscriptionsSet, SubscriptionParams{URL: url, Hours: hours(1000)}, nil); codeOf(err) != CodeInvalid {
		t.Errorf("1000 hours: %v", err)
	}
	if err := c.Call(ctx, MethodSubscriptionsSet, SubscriptionParams{URL: "https://elsewhere/", Hours: hours(3)}, nil); codeOf(err) != CodeNotFound {
		t.Errorf("a page nothing came from: %v", err)
	}
	// A name of the user's, the hours left as they are.
	name := "  My servers "
	if err := c.Call(ctx, MethodSubscriptionsSet, SubscriptionParams{URL: url, Name: &name}, nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range list() {
		if p.Subscription.Name != "My servers" || p.Subscription.Hours != 3 || p.Subscription.Title != "نورا VPN" {
			t.Errorf("%s named: %+v", p.ID, p.Subscription)
		}
	}
	long := strings.Repeat("x", 65)
	if err := c.Call(ctx, MethodSubscriptionsSet, SubscriptionParams{URL: url, Name: &long}, nil); codeOf(err) != CodeInvalid {
		t.Errorf("a name too long: %v", err)
	}

	// Frankfurt's way turned off; the page then gives Amsterdam in
	// Stockholm's place.
	p, err := s.store.Profile("novra-c1-de")
	if err != nil {
		t.Fatal(err)
	}
	p.Chains[0].Off = true
	if err := s.store.PutProfile(p, true); err != nil {
		t.Fatal(err)
	}
	second := []config.Profile{all, de, nl}
	serving.Store(&second)
	var r RefreshResult
	if err := c.Call(ctx, MethodProfilesRefresh, IDParams{ID: "novra-c1-se"}, &r); err != nil || !r.Changed || r.ID != "novra-c1" {
		t.Fatalf("refreshed through the one taken away: %+v, %v", r, err)
	}
	l = list()
	if _, ok := l["novra-c1-se"]; ok || len(l) != 3 || l["novra-c1-nl"].Name != "Amsterdam" {
		t.Errorf("after: %+v", l)
	}
	if sub := l["novra-c1-nl"].Subscription; sub.Hours != 3 || sub.Name != "My servers" {
		t.Errorf("the new one is not as the user asked: %+v", sub)
	}
	if p, _ := s.store.Profile("novra-c1-de"); len(p.Chains) != 2 || !p.Chains[0].Off || p.Chains[1].Off {
		t.Errorf("Frankfurt's way turned off came back on")
	}

	// Moved: to a page that gives nothing nothing changes; to another
	// address of the same page, the same profiles come from there.
	moved := page.URL + "/sub/other#pin=" + hex.EncodeToString(sum[:])
	nowhere := page.URL + "/x#pin=" + hex.EncodeToString(sum[:])
	none := []config.Profile{}
	serving.Store(&none)
	if err := c.Call(ctx, MethodSubscriptionsSet, SubscriptionParams{URL: url, NewURL: nowhere}, nil); codeOf(err) != CodeInvalid {
		t.Errorf("moved to a page with nothing: %v", err)
	}
	if l := list(); len(l) != 3 || l["novra-c1"].Subscription.URL != url {
		t.Errorf("moving to nothing changed: %+v", l)
	}
	serving.Store(&second)
	var moveResult ImportResult
	if err := c.Call(ctx, MethodSubscriptionsSet, SubscriptionParams{URL: url, NewURL: moved}, &moveResult); err != nil || len(moveResult.IDs) != 3 {
		t.Fatalf("moved: %+v, %v", moveResult, err)
	}
	l = list()
	for id, p := range l {
		if p.Subscription.URL != moved || p.Subscription.Name != "My servers" {
			t.Errorf("%s after the move: %+v", id, p.Subscription)
		}
	}
	if len(l) != 3 {
		t.Errorf("after the move: %+v", l)
	}

	// Deleted: every profile it gave.
	if err := c.Call(ctx, MethodSubscriptionsDelete, SubscriptionURLParams{URL: url}, nil); codeOf(err) != CodeNotFound {
		t.Errorf("deleting the old address: %v", err)
	}
	if err := c.Call(ctx, MethodSubscriptionsDelete, SubscriptionURLParams{URL: moved}, nil); err != nil {
		t.Fatal(err)
	}
	if l := list(); len(l) != 0 {
		t.Errorf("left after the delete: %+v", l)
	}
}

// What is due: as the user asks, as the page asks, never.
func TestSubscriptionDue(t *testing.T) {
	for _, c := range []struct {
		sub  store.Subscription
		want time.Duration
	}{
		{store.Subscription{}, 6 * time.Hour},
		{store.Subscription{Every: 12 * time.Hour}, 12 * time.Hour},
		{store.Subscription{Every: time.Minute}, time.Hour},
		{store.Subscription{Every: 12 * time.Hour, Hours: 2}, 2 * time.Hour},
		{store.Subscription{Every: 12 * time.Hour, Hours: -1}, 0},
	} {
		if got := dueEvery(c.sub); got != c.want {
			t.Errorf("%+v: due every %v, want %v", c.sub, got, c.want)
		}
	}
}

func TestTitleOf(t *testing.T) {
	for in, want := range map[string]string{
		"":         "",
		"Novra":    "Novra",
		"  Novra ": "Novra",
		"base64:" + base64.StdEncoding.EncodeToString([]byte("سرور من")): "سرور من",
		"base64:!!":                   "",
		"a\x00b\nc":                   "abc",
		string(make([]byte, 3)) + "x": "x",
	} {
		if got := titleOf(in); got != want {
			t.Errorf("titleOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSupportAndAnnounce(t *testing.T) {
	for in, want := range map[string]string{
		"https://t.me/x": "https://t.me/x", "tg://resolve?domain=x": "tg://resolve?domain=x", "mailto:a@b.example": "mailto:a@b.example",
		"javascript:alert(1)": "", "ftp://x/": "", "https://": "", "https://x/\x00": "",
	} {
		if got := supportOf(in); got != want {
			t.Errorf("support %q: %q, want %q", in, got, want)
		}
	}
	if got := announceOf("base64:!!"); got != "" {
		t.Errorf("bad base64: %q", got)
	}
	if got := announceOf(strings.Repeat("ا", 600)); len([]rune(got)) != 500 {
		t.Errorf("a long one: %d letters", len([]rune(got)))
	}
}
