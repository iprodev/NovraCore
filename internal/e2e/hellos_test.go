// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/hellos"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// A name that a server's panel gives for a mobile network reaches the phones on
// it the next time they connect, and those alone; what the user turned off
// stays off, no way is another for it, and the user's own names go before it.
func TestAMobileNetworksNamesReachItsPhones(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer origin.Close()
	hemn, _ := server.NewUser("hemn")
	s := startFileServer(t, ctx, hemn)
	// A way over TLS, which connects, and one through a CDN, which is not there.
	s.given(t, fmt.Sprintf("127.0.0.1:%d", s.port), server.Inbound{Type: server.InboundCDN, Host: "cdn.example.test", Path: "/x",
		Listen: fmt.Sprintf("127.0.0.1:%d", loopbackPort(t)), Address: fmt.Sprintf("127.0.0.1:%d", loopbackPort(t))})

	type phone struct {
		st       *store.Store
		eng      *engine.Engine
		settings config.Settings
		id       string
	}
	phones := map[string]*phone{}
	off := -1
	for _, network := range []string{"mobile 432-11", "mobile 432-35"} {
		st, err := store.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		p := s.profile(t, "hemn")
		off = slices.IndexFunc(p.Chains, func(c config.Chain) bool { return c.Session.Form() == config.FormOOB })
		if off < 0 || slices.IndexFunc(p.Chains, func(c config.Chain) bool { return c.Session.Form() == config.FormDecoy }) < 0 {
			t.Fatalf("the ways: %s", listed(p))
		}
		p.Chains[off].Off = true
		if err := st.PutProfile(p, false); err != nil {
			t.Fatal(err)
		}
		eng := engine.New(engine.Config{Registry: builtin.Registry(), Memory: st, Network: func() string { return network }})
		ectx, stop := context.WithCancel(ctx)
		stopped := make(chan struct{})
		go func() { eng.Run(ectx); close(stopped) }()
		t.Cleanup(func() { stop(); <-stopped })
		settings := config.DefaultSettings()
		settings.SOCKS5.Listen = "127.0.0.1:0"
		settings.Health.Targets = []string{origin.Listener.Addr().String()}
		settings.Discovery.Enabled = false
		phones[network] = &phone{st, eng, settings, p.ID}
	}
	holds := func(ph *phone) engine.CDNNow {
		t.Helper()
		p, err := ph.st.Profile(ph.id)
		if err != nil {
			t.Fatal(err)
		}
		now := ph.eng.CDNNow(p)
		if len(now) != 1 {
			t.Fatalf("what holds: %+v", now)
		}
		return now[0]
	}
	before := map[string]string{}
	for network, ph := range phones {
		if now := holds(ph); now.NamesFrom != hellos.Builtin || !slices.Equal(now.Names, hellos.Initial().Names) {
			t.Errorf("%s, nothing given yet: %+v", network, now)
		}
		p, _ := ph.st.Profile(ph.id)
		for _, c := range p.Chains {
			before[network] += c.Digest() + " "
		}
	}

	// The panel sets a name for one of them.
	if err := s.SetCDN(hellos.Given{By: map[string]hellos.Settings{"432-11": {Names: []string{"mci.example.test"}}}}); err != nil {
		t.Fatal(err)
	}
	for network, ph := range phones {
		p, err := ph.st.Profile(ph.id)
		if err != nil {
			t.Fatal(err)
		}
		if err := ph.eng.Connect(ctx, p, ph.settings, engine.ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		// Taken up without a word: the ways are what they were.
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if p, err = ph.st.Profile(ph.id); err == nil && slices.ContainsFunc(p.Chains, func(c config.Chain) bool { return bytes.Contains(c.Session.Options, []byte("mci.example.test")) }) {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("%s: what the panel set did not come: %s", network, ph.eng.Status().Error)
			}
		}
		after := ""
		for _, c := range p.Chains {
			after += c.Digest() + " "
		}
		if after != before[network] || !p.Chains[off].Off {
			t.Errorf("%s: another name made other ways, or turned one on: %s", network, listed(p))
		}
	}
	mci, irancell := phones["mobile 432-11"], phones["mobile 432-35"]
	if now := holds(mci); now.NamesFrom != hellos.Panel || !slices.Equal(now.Names, []string{"mci.example.test"}) || now.Shown != "mci.example.test" {
		t.Errorf("on the network it is for: %+v", now)
	}
	if now := holds(irancell); now.NamesFrom != hellos.Builtin {
		t.Errorf("on another network: %+v", now)
	}
	mci.eng.ApplyCDN(config.CDNSettings{Names: []string{"mine.example.test"}})
	if now := holds(mci); now.NamesFrom != hellos.User || !slices.Equal(now.Names, []string{"mine.example.test"}) {
		t.Errorf("with the user's own: %+v", now)
	}
	mci.eng.ApplyCDN(config.CDNSettings{})
	if now := holds(mci); now.NamesFrom != hellos.Panel {
		t.Errorf("the user's own taken away: %+v", now)
	}
}
