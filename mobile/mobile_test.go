// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package mobile

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"golang.org/x/sys/unix"
)

// phone is the app's side in a test. The device it hands out is one end
// of a pair of datagram sockets, each datagram a packet; the other end is
// joined to stand-in applications, as the system joins a real device to
// the phone's.
type phone struct {
	t    *testing.T
	apps *testpeer.Apps

	mu        sync.Mutex
	asked     []string
	events    []string
	refuse    error
	resolver  string
	addresses string
	network   string
}

func (p *phone) OpenTun(name string, mtu int, address4, address6, dns string) (int, error) {
	p.mu.Lock()
	p.asked = append(p.asked, strings.Join([]string{name, address4, address6, dns}, " "))
	refuse := p.refuse
	p.mu.Unlock()
	if refuse != nil {
		return 0, refuse
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		return 0, err
	}
	system := pair[1]
	go func() { // what applications send goes into the device
		buf := make([]byte, 2000)
		for {
			n, err := p.apps.ReadPacket(buf)
			if err != nil {
				unix.Close(system)
				return
			}
			unix.Write(system, buf[:n])
		}
	}()
	go func() { // and what comes out of it goes to them
		buf := make([]byte, 2000)
		for {
			n, err := unix.Read(system, buf)
			if err != nil || n == 0 {
				return
			}
			p.apps.WritePacket(buf[:n])
		}
	}()
	return pair[0], nil
}

func (p *phone) Resolvers() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.resolver
}

func (p *phone) Network() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.network
}

func (p *phone) Addresses() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.addresses
}

func (p *phone) Event(event string) {
	p.mu.Lock()
	p.events = append(p.events, event)
	p.mu.Unlock()
}

// state returns the last state the phone was told of.
func (p *phone) state() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := len(p.events) - 1; i >= 0; i-- {
		var e struct {
			Status *struct {
				State string `json:"state"`
			} `json:"status"`
		}
		if json.Unmarshal([]byte(p.events[i]), &e) == nil && e.Status != nil {
			return e.Status.State
		}
	}
	return ""
}

func (p *phone) await(state string) {
	p.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for p.state() != state {
		if time.Now().After(deadline) {
			p.t.Fatalf("the phone was last told %q, not %q", p.state(), state)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// awaitEvent waits until the phone was sent an event that holds text.
func (p *phone) awaitEvent(text string) {
	p.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		p.mu.Lock()
		events := append([]string(nil), p.events...)
		p.mu.Unlock()
		for _, e := range events {
			if strings.Contains(e, text) {
				return
			}
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("the phone was not sent %q; it was sent %q", text, events)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The engine as an app has it: the control API through Call, the events
// through the host, and the phone's traffic through a device the host
// hands over.
func TestService(t *testing.T) {
	apps, err := testpeer.NewApps(netip.MustParseAddr("198.18.110.2"))
	if err != nil {
		t.Fatal(err)
	}
	defer apps.Close()
	exits := testpeer.NewExits()
	registry := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exits.Spec()} {
		if err := registry.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	host := &phone{t: t, apps: apps, resolver: "192.168.1.1, fe80::1%wlan0", network: "mobile 432-11"}
	dir := t.TempDir()
	s, err := start(dir, host, registry)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method string, params any) string {
		t.Helper()
		raw := ""
		if params != nil {
			b, _ := json.Marshal(params)
			raw = string(b)
		}
		out, err := s.Call(method, raw)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return out
	}

	// An app's own defaults: the device, and no proxy.
	var settings config.Settings
	if err := json.Unmarshal([]byte(call("settings.get", nil)), &settings); err != nil {
		t.Fatal(err)
	}
	if !settings.TUN.Enabled || settings.SOCKS5.Listen != config.SOCKS5Off {
		t.Errorf("the settings of a new app: %+v", settings)
	}
	settings.Health.Targets = []string{"health.test:443"}
	settings.TUN.DNS = []string{"tcp://198.51.100.99"}
	settings.Routing.Direct = []string{"iran"}
	call("settings.put", map[string]any{"settings": settings})

	link, err := config.EncodeLink(testpeer.ExitsProfile("home", "a"))
	if err != nil {
		t.Fatal(err)
	}
	if got := call("profiles.import", map[string]any{"link": link}); !strings.Contains(got, `"id":"home"`) {
		t.Fatalf("the import: %s", got)
	}
	if got := call("engine.status", nil); !strings.Contains(got, `"state":"idle"`) || !strings.Contains(got, `"version":"novra `) {
		t.Errorf("the status of a new engine: %s", got)
	}
	if got := call("engine.disconnect", nil); got != "null" {
		t.Errorf("a call that returns nothing returned %q", got)
	}

	// What goes wrong comes with the API's code.
	for method, want := range map[string]int{"engine.connect": 1, "no.such": -32601, "events.subscribe": -32601} {
		_, err := s.Call(method, `{"profile":"missing"}`)
		var failure struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if err == nil || json.Unmarshal([]byte(err.Error()), &failure) != nil || failure.Message == "" {
			t.Fatalf("%s: %v", method, err)
		}
		if method != "no.such" && failure.Code != want {
			t.Errorf("%s failed with code %d: %s", method, failure.Code, failure.Message)
		}
	}
	if _, err := s.Call("profiles.import", `not json`); err == nil {
		t.Error("parameters that are not JSON were taken")
	}

	// Connecting asks the phone for the device, and the phone's
	// applications are carried.
	call("engine.connect", map[string]any{"profile": "home"})
	host.await("connected")
	host.mu.Lock()
	asked := strings.Join(host.asked, "; ")
	host.mu.Unlock()
	if asked != "novra0 198.18.110.1/30 fd6e:6f76:7261::1/126 198.18.110.2" {
		t.Errorf("the device was asked for as %q", asked)
	}
	// The network is as the phone names it.
	if got := call("engine.status", nil); !strings.Contains(got, `"tun":"novra0"`) || !strings.Contains(got, `"network":"mobile 432-11"`) {
		t.Errorf("the status when connected: %s", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := apps.DialContext(ctx, "tcp", "echo.test:80")
	if err != nil {
		t.Fatalf("an application's connection, by name: %v", err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte("through the phone's device"))
	got := make([]byte, 26)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "through the phone's device" {
		t.Fatalf("the echo: %q, %v", got, err)
	}
	conn.Close()
	// What an application sent through the device is counted, and an
	// app that asks the status again is told so: the engine tells of its
	// state when it changes, and the counts change without it.
	var counts struct {
		Sent     uint64 `json:"bytes_sent"`
		Received uint64 `json:"bytes_received"`
	}
	if err := json.Unmarshal([]byte(call("engine.status", nil)), &counts); err != nil {
		t.Fatal(err)
	}
	if counts.Sent < 26 || counts.Received < 26 {
		t.Errorf("after 26 bytes each way through the device the status counts %d sent, %d received", counts.Sent, counts.Received)
	}
	s.NetworkChanged() // looked at now; the tunnel is fine, so nothing changes
	time.Sleep(100 * time.Millisecond)
	if host.state() != "connected" {
		t.Errorf("after a change of network that changed nothing: %s", host.state())
	}

	call("engine.disconnect", nil)
	host.await("idle")

	// A phone that will not give a device: said, and the engine is as it
	// was. The first refusal is the user's, who was asked and said no.
	host.mu.Lock()
	host.refuse = errors.New("the user did not allow it")
	host.mu.Unlock()
	if _, err := s.Call("engine.connect", `{"profile":"home"}`); err == nil || !strings.Contains(err.Error(), "the user did not allow it") {
		t.Errorf("connecting without a device: %v", err)
	}
	host.await("failed")

	s.Close()
	// The store outlives the service: a new one finds the profile.
	host2 := &phone{t: t, apps: apps}
	again, err := start(dir, host2, registry)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := again.Call("profiles.list", ""); err != nil || !strings.Contains(out, `"id":"home"`) {
		t.Errorf("the profiles after starting again: %s, %v", out, err)
	}
	if out, _ := again.Call("settings.get", ""); !strings.Contains(out, `"direct":["iran"]`) {
		t.Errorf("the settings after starting again: %s", out)
	}
	again.Close()

	if _, err := Start(t.TempDir(), nil); err == nil {
		t.Error("an engine started without a host")
	}
	if !strings.HasPrefix(Version(), "novra ") {
		t.Errorf("the version: %q", Version())
	}
}

// The log that an app shows, and that its user sends to whoever helps, is the engine's: what
// the control API tells its log is in it too, who asked to disconnect above all, and that a
// subscription could not be fetched, with what is secret of it hidden as in all of it.
func TestTheLogOfTheAppHasWhatTheControlAPITells(t *testing.T) {
	exits := testpeer.NewExits()
	registry := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exits.Spec()} {
		if err := registry.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen, settings.Log.Level = "127.0.0.1:0", "debug"
	settings.Health.Targets = []string{"health.test:443"}
	for _, err := range []error{
		st.PutSettings(settings),
		st.PutProfile(testpeer.ExitsProfile("home", "a"), false),
		// Nobody is there; it is due, never having been fetched.
		st.PutSubscription("home", store.Subscription{URL: "http://127.0.0.1:1/sub/a-secret-token"}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	host := &phone{t: t}
	s, err := start(dir, host, registry)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	host.awaitEvent("a subscription could not be fetched again")
	if _, err := s.Call("engine.connect", `{"profile":"home"}`); err != nil {
		t.Fatal(err)
	}
	host.await("connected")
	if _, err := s.Call("engine.disconnect", `{"by":"notification"}`); err != nil {
		t.Fatal(err)
	}
	host.awaitEvent(`"asked by":"the notification`)
	host.mu.Lock()
	defer host.mu.Unlock()
	for _, e := range host.events {
		if strings.Contains(e, "a-secret-token") {
			t.Errorf("the log gives the subscription away: %s", e)
		}
	}
}

// Sharing without a password is turned on and off while the phone is connected: at once, and an
// application's download goes on through both. What comes to the phone's address on the mobile
// network is not answered.
func TestSharingAtOnce(t *testing.T) {
	apps, err := testpeer.NewApps(netip.MustParseAddr("198.18.110.2"))
	if err != nil {
		t.Fatal(err)
	}
	defer apps.Close()
	exits := testpeer.NewExits()
	registry := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exits.Spec()} {
		if err := registry.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	host := &phone{t: t, apps: apps, network: "mobile 432-11", addresses: "127.0.0.1, 127.0.0.5,mobile 127.0.0.9,mobile fe80::1%rmnet0, nonsense"}
	s, err := start(t.TempDir(), host, registry)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	put := func(settings config.Settings) error {
		raw, _ := json.Marshal(map[string]any{"settings": settings})
		_, err := s.Call("settings.put", string(raw))
		return err
	}
	var settings config.Settings
	out, _ := s.Call("settings.get", "")
	if err := json.Unmarshal([]byte(out), &settings); err != nil {
		t.Fatal(err)
	}
	settings.Health.Targets = []string{"health.test:443"}
	settings.TUN.DNS = []string{"tcp://198.51.100.99"}
	if err := put(settings); err != nil {
		t.Fatal(err)
	}
	link, _ := config.EncodeLink(testpeer.ExitsProfile("home", "a"))
	for method, params := range map[string]string{"profiles.import": `{"link":` + strconv.Quote(link) + `}`} {
		if _, err := s.Call(method, params); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Call("engine.connect", `{"profile":"home"}`); err != nil {
		t.Fatal(err)
	}
	host.await("connected")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	own, err := apps.DialContext(ctx, "tcp", "echo.test:80")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	own.SetDeadline(time.Now().Add(30 * time.Second))
	goesOn := func(when string) {
		t.Helper()
		got := make([]byte, 5)
		own.Write([]byte("novra"))
		if _, err := io.ReadFull(own, got); err != nil || string(got) != "novra" {
			t.Fatalf("the phone's own connection %s: %q, %v", when, got, err)
		}
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	shares := settings
	shares.HTTP = config.HTTPSettings{Listen: "0.0.0.0:" + strconv.Itoa(port), Open: true}
	asks := func(at string) (string, error) {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(at, strconv.Itoa(port)), time.Second)
		if err != nil {
			return "", err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, "CONNECT echo.test:80 HTTP/1.1\r\nHost: echo.test:80\r\n\r\n")
		line, err := bufio.NewReader(conn).ReadString('\n')
		return line, err
	}
	for range 2 {
		begun := time.Now()
		if err := put(shares); err != nil {
			t.Fatal(err)
		}
		if line, err := asks("127.0.0.5"); err != nil || !strings.Contains(line, " 200 ") || time.Since(begun) > time.Second {
			t.Fatalf("turned on: %q, %v, after %v", line, err, time.Since(begun))
		}
		if line, err := asks("127.0.0.9"); err == nil {
			t.Fatalf("at the mobile network's address: %q", line)
		}
		goesOn("once it was turned on")
		if err := put(settings); err != nil {
			t.Fatal(err)
		}
		if line, err := asks("127.0.0.5"); err == nil {
			t.Fatalf("turned off: %q", line)
		}
		goesOn("once it was turned off")
	}
	// A password left out opens nothing.
	shares.HTTP.Open = false
	if err := put(shares); err == nil || !strings.Contains(err.Error(), "needs a username and a password") {
		t.Errorf("neither a password nor the word for none: %v", err)
	}
	if line, err := asks("127.0.0.5"); err == nil {
		t.Errorf("and it is open: %q", line)
	}
}
