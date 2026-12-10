// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// What the rules send through another profile goes through that profile's
// chain, built when it is first needed, built again once it stops, and
// taken down with the session.
func TestOtherProfiles(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	main := testpeer.ExitsProfile("main", "a")
	office := testpeer.ExitsProfile("office", "o1", "o2")
	settings := settingsFor()
	settings.Routing = router.Config{Rules: []router.Rule{
		{Domain: []string{"domain:office.test"}, Outbound: "office"},
		{Domain: []string{"full:main.test"}, Outbound: "main"},
		{Domain: []string{"full:gone.test"}, Outbound: "gone"},
	}}

	// Each profile a rule names has to be there.
	err := e.Connect(ctx, main, settings, ConnectOptions{Others: map[string]config.Profile{"office": office}})
	if !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), `"gone"`) {
		t.Fatalf("a rule naming a profile that is not there: %v", err)
	}
	settings.Routing.Rules = settings.Routing.Rules[:2]
	others, err := Others(settings.Routing, main.ID, func(id string) (config.Profile, error) {
		if id == "office" {
			return office, nil
		}
		return config.Profile{}, errors.New("no such profile")
	})
	if err != nil || len(others) != 1 {
		t.Fatalf("others: %v, %v", others, err)
	}
	if err := e.Connect(ctx, main, settings, ConnectOptions{Others: others}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	if len(s.Others) != 1 || s.Others[0].Profile != "office" || s.Others[0].State != "idle" {
		t.Errorf("before anything went through the other profile: %+v", s.Others)
	}
	if built := w.Builds(); built != "a" {
		t.Errorf("built when connecting: %q", built)
	}
	w.Through()

	echo := func(dst string) {
		t.Helper()
		conn, code := throughProxy(t, s.SOCKS5, dst)
		if conn == nil {
			t.Fatalf("%s: the proxy refused with %d", dst, code)
		}
		defer conn.Close()
		conn.Write([]byte("ping"))
		got := make([]byte, 4)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
			t.Fatalf("%s: the echo: %q, %v", dst, got, err)
		}
	}
	echo("www.office.test:443")
	echo("intranet.office.test:80")
	echo("main.test:443")
	echo("elsewhere.test:443")
	got := w.Through()
	// The other chain is checked once it is up, as the connected one is.
	got = slices.DeleteFunc(got, func(s string) bool { return strings.HasSuffix(s, ">health.test:443") })
	want := []string{"o1>www.office.test:443", "o1>intranet.office.test:80", "a>main.test:443", "a>elsewhere.test:443"}
	if !slices.Equal(got, want) {
		t.Errorf("through: %q, want %q", got, want)
	}
	s = e.Status()
	if len(s.Others) != 1 || s.Others[0].State != "connected" || s.Others[0].Chain != "fake-o1 > direct" {
		t.Errorf("the other profile, up: %+v", s.Others)
	}
	if built := w.Builds(); built != "o1" {
		t.Errorf("built for the other profile: %q", built)
	}

	// Once its chain stops carrying traffic it is dropped, and the next
	// connection through it builds it again, its next chain if the first
	// cannot be built.
	w.Break("o1", true)
	w.Silence("o1", true)
	deadline := time.Now().Add(10 * time.Second)
	for e.Status().Others[0].State != "idle" {
		if time.Now().After(deadline) {
			t.Fatalf("the lost chain was not dropped: %+v", e.Status().Others)
		}
		time.Sleep(20 * time.Millisecond)
	}
	echo("www.office.test:443")
	if s = e.Status(); s.Others[0].Chain != "fake-o2 > direct" {
		t.Errorf("built again: %+v", s.Others)
	}
	if s.State != StateConnected {
		t.Errorf("the connected profile was disturbed: %+v", s)
	}

	// A profile none of whose chains connects: what goes through it is
	// refused at once for a while, and the rest is not disturbed.
	w.Break("o2", true)
	w.Silence("o2", true)
	for e.Status().Others[0].State != "idle" {
		if time.Now().After(deadline.Add(10 * time.Second)) {
			t.Fatalf("the lost chain was not dropped: %+v", e.Status().Others)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if conn, code := throughProxy(t, s.SOCKS5, "www.office.test:443"); conn != nil || code != byte(transport.DialNetworkUnreachable) {
		t.Errorf("through a profile that does not connect: code %d", code)
	}
	if s = e.Status(); s.Others[0].State != "failed" || s.Others[0].Error == "" {
		t.Errorf("a profile that did not connect: %+v", s.Others)
	}
	start := time.Now()
	if conn, _ := throughProxy(t, s.SOCKS5, "www.office.test:443"); conn != nil || time.Since(start) > 2*time.Second {
		t.Errorf("tried again at once, %v", time.Since(start))
	}
	echo("elsewhere.test:443")

	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if open := w.Open(); open != 0 {
		t.Errorf("%d exits left open", open)
	}
	if s = e.Status(); len(s.Others) != 0 {
		t.Errorf("after disconnecting: %+v", s.Others)
	}
}
