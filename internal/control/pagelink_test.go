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
)

// reaching gives p's chains the server and the user of peer.
func reaching(p config.Profile, peer string) config.Profile {
	for i := range p.Chains {
		p.Chains[i].Session = &config.Stage{Type: "tls", Options: fmt.Appendf(nil, `{"type":"tls","server":"%s-%d.test:443","server_key":%q,"user_key":"u"}`, peer, i, peer)}
		p.Chains[i].Exit = config.Stage{Type: "relay", Options: []byte(`{"type":"relay"}`)}
		p.Chains[i].Carrier = config.Stage{Type: "direct", Options: []byte(`{"type":"direct"}`)}
	}
	return p
}

func ofChains(id string, n int) config.Profile {
	p := config.Profile{Schema: config.SchemaVersion, ID: id, Name: id}
	p.Chains = make([]config.Chain, n)
	return p
}

// A link that says its page gives its profiles at once, though the page
// does not answer; they are fetched from there as soon as it does, what the
// user turned off staying off. Opened again, nothing is added twice.
func TestAPagesLinkIsTakenAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s := start(t)
	c := s.client(t)

	was := []config.Profile{reaching(ofChains("novra-c1-de", 2), "de"), reaching(ofChains("novra-c1-se", 1), "se")}
	is := []config.Profile{reaching(ofChains("novra-c1-de", 3), "de"), reaching(ofChains("novra-c1-se", 1), "se")}
	links := func(profiles []config.Profile) (out []string) {
		for _, p := range profiles {
			l, err := config.EncodeLink(p)
			if err != nil {
				t.Error(err)
			}
			out = append(out, l)
		}
		return out
	}
	var up atomic.Bool
	page := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			http.Error(w, "not now", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Subscription-Userinfo", "upload=10; download=20; total=1000")
		for _, l := range links(is) {
			fmt.Fprintln(w, l)
		}
	}))
	defer page.Close()
	sum := sha256.Sum256(page.Certificate().Raw)
	url := page.URL + "/sub/token#pin=" + hex.EncodeToString(sum[:])
	link, err := config.EncodePageLink(url, "نورا", links(was))
	if err != nil {
		t.Fatal(err)
	}

	stopped := make(chan struct{})
	kctx, stop := context.WithCancel(ctx)
	go func() { s.srv.KeepSubscriptions(kctx); close(stopped) }()
	defer func() { stop(); <-stopped }()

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

	// Added by hand before, one of them: it is the page's from now on.
	hand := reaching(ofChains("mine", 2), "de")
	hand.Chains[1].Off = true
	if err := s.store.PutProfile(hand, false); err != nil {
		t.Fatal(err)
	}
	var got ImportResult
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{Link: link}, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "mine" || len(got.IDs) != 2 || got.IDs[1] != "novra-c1-se" {
		t.Fatalf("imported: %+v", got)
	}
	l := list()
	if len(l) != 2 {
		t.Fatalf("the profiles: %+v", l)
	}
	for id, p := range l {
		if p.Subscription == nil || p.Subscription.URL != url || p.Subscription.Title != "نورا" || !p.Subscription.Fetched.IsZero() {
			t.Errorf("%s, its page not reached yet: %+v", id, p.Subscription)
		}
	}

	up.Store(true)
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{Link: link}, &got); err != nil {
		t.Fatal(err)
	}
	for l = list(); l["mine"].Subscription.Fetched.IsZero(); l = list() {
		if ctx.Err() != nil {
			t.Fatal("the page was not fetched")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(l) != 2 || len(l["mine"].Chains) != 3 || len(l["mine"].Off) != 1 || l["mine"].Off[0] != 1 || l["mine"].Subscription.Total != 1000 {
		t.Errorf("after the page was fetched: %+v, %+v", l, l["mine"].Subscription)
	}

	// Under an ID asked for: its first profile.
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{Link: link, ID: "copy"}, &got); err != nil || got.ID != "copy" || list()["copy"].Subscription == nil {
		t.Errorf("under another ID: %+v, %v", got, err)
	}
}
