// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/service"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// The tests keep out of the settings of whoever runs them: what the
// commands take for the user's own directory is a temporary one.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "novra-home")
	if err != nil {
		panic(err)
	}
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		os.Setenv(name, home)
	}
	status := m.Run()
	os.RemoveAll(home)
	os.Exit(status)
}

// shortDir returns a directory with a path short enough for a socket in
// it.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "nv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestProfileCommands(t *testing.T) {
	dir := shortDir(t)
	link, err := config.EncodeLink(testpeer.ExitsProfile("warp", "a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	// The ID a profile got is what is printed: the one in the link, the
	// next free one, or the one given.
	for i, c := range []struct {
		args []string
		want string
	}{
		{[]string{"profile", "add", "-dir", dir, link}, "warp"},
		{[]string{"profile", "add", "-dir", dir, link}, "warp-2"},
		{[]string{"profile", "add", "-dir", dir, "-replace", link}, "warp"},
		{[]string{"profile", "add", "-dir", dir, "-id", "home", link}, "home"},
		{[]string{"profile", "add", "-dir", dir, "-"}, "cli"}, // a profile in JSON, here from stdin
	} {
		status, out, stderr := execute(profileJSON, c.args...)
		if status != 0 || out != c.want+"\n" {
			t.Fatalf("add %d: status %d, %q, %s", i, status, out, stderr)
		}
	}
	status, out, _ := execute("", "profile", "list", "-dir", dir)
	if status != 0 || out != "cli\tCLI test\n\trelay > direct\nhome\tWarp\n\tfake > direct\n\tfake > direct\nwarp\tWarp\n\tfake > direct\n\tfake > direct\nwarp-2\tWarp\n\tfake > direct\n\tfake > direct\n" {
		t.Errorf("list: status %d\n%s", status, out)
	}
	if status, out, _ := execute("", "profile", "show", "-dir", dir, "home"); status != 0 || !strings.Contains(out, `"id": "home"`) || !strings.Contains(out, `"name": "a"`) {
		t.Errorf("show: status %d\n%s", status, out)
	}
	// As a link, to carry it elsewhere; it is the link it came from but
	// for the ID.
	status, out, _ = execute("", "profile", "show", "-dir", dir, "-link", "warp")
	if status != 0 || strings.TrimSpace(out) != link {
		t.Errorf("show -link: status %d\n%s", status, out)
	}
	if status, _, stderr := execute("", "profile", "remove", "-dir", dir, "warp-2"); status != 0 {
		t.Errorf("remove: %d %s", status, stderr)
	}
	if _, out, _ := execute("", "profile", "list", "-dir", dir); strings.Contains(out, "warp-2") {
		t.Errorf("after removing: %s", out)
	}
	// The profiles are files of their owner's, as the engine reads them.
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := st.Profile("home"); err != nil || len(p.Chains) != 2 {
		t.Errorf("the stored profile: %+v, %v", p, err)
	}

	for name, c := range map[string]struct {
		args   []string
		status int
		reason string
	}{
		"nothing to do":          {[]string{"profile"}, 2, "say add, list, show or remove"},
		"something else":         {[]string{"profile", "edit"}, 2, `there is no command "profile edit"`},
		"nothing to add":         {[]string{"profile", "add"}, 2, "the link is missing"},
		"no profile to show":     {[]string{"profile", "show", "-dir", dir}, 2, "the profile's ID is missing"},
		"a link that is none":    {[]string{"profile", "add", "-dir", dir, "novra://???"}, 1, "link"},
		"a profile not there":    {[]string{"profile", "show", "-dir", dir, "nope"}, 1, "no such profile"},
		"removing one not there": {[]string{"profile", "remove", "-dir", dir, "nope"}, 1, "no such profile"},
		"an ID that is none":     {[]string{"profile", "add", "-dir", dir, "-id", "My Profile", link}, 1, "My Profile"},
	} {
		status, _, stderr := execute("", c.args...)
		if status != c.status || !strings.Contains(stderr, c.reason) {
			t.Errorf("%s: status %d, %s", name, status, stderr)
		}
	}

	// Without -dir it is the user's own directory.
	if status, out, stderr := execute("", "profile", "add", link); status != 0 || out != "warp\n" {
		t.Fatalf("add without -dir: %d %s", status, stderr)
	}
	base, _ := os.UserConfigDir()
	if _, err := os.Stat(filepath.Join(base, "novra", "profiles", "warp.json")); err != nil {
		t.Errorf("the profile is not in the user's directory: %v", err)
	}
}

func TestSettingsCommands(t *testing.T) {
	dir := shortDir(t)
	status, out, _ := execute("", "settings", "-dir", dir)
	var settings config.Settings
	if err := json.Unmarshal([]byte(out), &settings); status != 0 || err != nil || settings.SOCKS5.Listen != "127.0.0.1:1080" {
		t.Fatalf("settings: status %d, %v\n%s", status, err, out)
	}
	for _, set := range [][2]string{
		{"socks5.listen", "127.0.0.1:1081"},
		{"connect_on_start", "7"}, // a profile may be called 7: text stays text
		{"health.interval_s", "30"},
		{"health.targets", `["9.9.9.9:443"]`},
		{"reconnect.give_up_after_s", "600"},
		// In a group left out while all of it is as by default.
		{"experimental.masque_connections", "3"},
		// Lists, of texts and of numbers.
		{"warp.names", "a.example.test, b.example.test"},
		{"warp.http2.ports", "443,8443"},
		{"warp.http3.ports", "500"},
	} {
		if status, _, stderr := execute("", "settings", "set", "-dir", dir, set[0], set[1]); status != 0 {
			t.Fatalf("set %s: %d %s", set[0], status, stderr)
		}
	}
	_, out, _ = execute("", "settings", "-dir", dir)
	json.Unmarshal([]byte(out), &settings)
	if settings.SOCKS5.Listen != "127.0.0.1:1081" || settings.ConnectOnStart != "7" || settings.Health.IntervalS != 30 ||
		len(settings.Health.Targets) != 1 || settings.Reconnect.GiveUpAfterS != 600 || settings.Experimental.MASQUEConnections != 3 ||
		len(settings.WARP.Names) != 2 || !slices.Equal(settings.WARP.HTTP2.Ports, []int{443, 8443}) || !slices.Equal(settings.WARP.HTTP3.Ports, []int{500}) {
		t.Errorf("after setting: %+v", settings)
	}
	for name, c := range map[string]struct {
		args   []string
		status int
		reason string
	}{
		"a setting nobody knows":    {[]string{"settings", "set", "-dir", dir, "socks5.port", "1080"}, 1, `there is no setting "socks5.port"`},
		"a group nobody knows":      {[]string{"settings", "set", "-dir", dir, "proxy.listen", "x"}, 1, `there is no setting "proxy.listen"`},
		"a value that will not do":  {[]string{"settings", "set", "-dir", dir, "socks5.listen", "0.0.0.0:1080"}, 1, "needs a username and a password"},
		"a value of another kind":   {[]string{"settings", "set", "-dir", dir, "health.interval_s", "often"}, 1, "settings"},
		"a number that will not do": {[]string{"settings", "set", "-dir", dir, "warp.http2.ports", "443,70000"}, 1, "warp.http2: ports"},
		"no name":                   {[]string{"settings", "set"}, 2, "the setting's name is missing"},
		"no value":                  {[]string{"settings", "set", "socks5.listen"}, 2, "the setting's value is missing"},
		"something else":            {[]string{"settings", "get"}, 2, `unexpected argument "get"`},
	} {
		status, _, stderr := execute("", c.args...)
		if status != c.status || !strings.Contains(stderr, c.reason) {
			t.Errorf("%s: status %d, %s", name, status, stderr)
		}
	}
	// What did not do was not kept.
	_, out, _ = execute("", "settings", "-dir", dir)
	if !strings.Contains(out, `"listen": "127.0.0.1:1081"`) {
		t.Errorf("after settings that were refused:\n%s", out)
	}
}

// The routing rules are settings like the others, a list of names can be
// written with commas, and novra route says what the rules make of a
// destination.
func TestRoutingCommands(t *testing.T) {
	dir := shortDir(t)
	route := func(args ...string) string {
		t.Helper()
		status, out, stderr := execute("", append([]string{"route", "-dir", dir}, args...)...)
		if status != 0 {
			t.Fatalf("route %v: %d %s", args, status, stderr)
		}
		return out
	}
	set := func(name, value string) {
		t.Helper()
		if status, _, stderr := execute("", "settings", "set", "-dir", dir, name, value); status != 0 {
			t.Fatalf("set %s %s: %d %s", name, value, status, stderr)
		}
	}

	// Without rules everything goes through the tunnel.
	if out := route("example.ir", "192.168.1.1:80"); out != "tcp example.ir:443: tunnel (default)\ntcp 192.168.1.1:80: tunnel (default)\n" {
		t.Errorf("without rules:\n%s", out)
	}

	set("routing.direct", "iran, private")
	_, out, _ := execute("", "settings", "-dir", dir)
	var settings config.Settings
	if err := json.Unmarshal([]byte(out), &settings); err != nil || strings.Join(settings.Routing.Direct, "+") != "iran+private" {
		t.Fatalf("after setting routing.direct: %v\n%s", err, out)
	}
	want := `tcp example.ir:443: direct (list ir)
tcp example.com:443: tunnel (default)
tcp 2.144.0.1:443: direct (list ir)
tcp 192.168.1.1:80: direct (list private)
tcp [2001:4860:4860::8888]:443: tunnel (default)
tcp [fe80::1]:22: direct (list private)
`
	if out := route("example.ir", "example.com:443", "2.144.0.1", "192.168.1.1:80", "2001:4860:4860::8888", "[fe80::1]:22"); out != want {
		t.Errorf("with the lists:\n%s", out)
	}

	// Rules, as JSON; they come before the lists.
	set("routing.rules", `[{"domain_suffix":["ads.example"],"action":"block"},{"network":"udp","port":["443"],"action":"block"}]`)
	if out := route("x.ads.example", "example.ir"); out != "tcp x.ads.example:443: block (rule 1)\ntcp example.ir:443: direct (list ir)\n" {
		t.Errorf("with rules:\n%s", out)
	}
	if out := route("-udp", "example.ir:443", "example.ir:53"); out != "udp example.ir:443: block (rule 2)\nudp example.ir:53: direct (list ir)\n" {
		t.Errorf("with rules, over UDP:\n%s", out)
	}

	// A list of the user's.
	list := filepath.Join(dir, "work.txt")
	if err := os.WriteFile(list, []byte("intranet.example\n10.20.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"work": list})
	set("routing.lists", string(raw))
	set("routing.direct", "work")
	set("routing.default", "block")
	if out := route("wiki.intranet.example", "example.ir"); out != "tcp wiki.intranet.example:443: direct (list work)\ntcp example.ir:443: block (default)\n" {
		t.Errorf("with a list of the user's:\n%s", out)
	}
	// A list that cannot be read is said when the rules are asked.
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	if status, _, stderr := execute("", "route", "-dir", dir, "example.ir"); status != 1 || !strings.Contains(stderr, `routing.list "work"`) {
		t.Errorf("a list that is gone: %d %s", status, stderr)
	}

	// None again.
	set("routing.direct", "")
	set("routing.default", "tunnel")
	set("routing.rules", "[]")
	if out := route("example.ir"); out != "tcp example.ir:443: tunnel (default)\n" {
		t.Errorf("after taking the rules away:\n%s", out)
	}
	// Other lists of texts take commas too; text stays text.
	set("health.targets", "9.9.9.9:443,1.0.0.1:443")
	_, out, _ = execute("", "settings", "-dir", dir)
	json.Unmarshal([]byte(out), &settings)
	if strings.Join(settings.Health.Targets, "+") != "9.9.9.9:443+1.0.0.1:443" {
		t.Errorf("health.targets with commas: %v", settings.Health.Targets)
	}

	for name, c := range map[string]struct {
		args   []string
		status int
		reason string
	}{
		"a list nobody knows":      {[]string{"settings", "set", "-dir", dir, "routing.direct", "nowhere"}, 1, `invalid settings: routing.direct: there is no list "nowhere"`},
		"an action nobody knows":   {[]string{"settings", "set", "-dir", dir, "routing.default", "drop"}, 1, "invalid settings: routing.default"},
		"a rule that will not do":  {[]string{"settings", "set", "-dir", dir, "routing.rules", `[{"ip":["example.com"],"action":"direct"}]`}, 1, "routing.rules[0]: ip"},
		"a setting nobody knows":   {[]string{"settings", "set", "-dir", dir, "routing.bypass", "iran"}, 1, `there is no setting "routing.bypass"`},
		"commas where text is due": {[]string{"settings", "set", "-dir", dir, "socks5.listen", "a,b"}, 1, "socks5.listen"},
		"nothing to route":         {[]string{"route", "-dir", dir}, 2, "usage"},
		"what is no destination":   {[]string{"route", "-dir", dir, "not a host"}, 2, "not a host"},
	} {
		status, _, stderr := execute("", c.args...)
		if status != c.status || !strings.Contains(stderr, c.reason) {
			t.Errorf("%s: status %d, %s", name, status, stderr)
		}
	}
}

// novrad stands in for the service: the same engine, store and socket,
// with exits a test controls in place of the real ones.
func novrad(t *testing.T, dir string) *testpeer.Exits {
	t.Helper()
	exits := testpeer.NewExits()
	reg := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exits.Spec()} {
		if err := reg.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- service.Run(ctx, service.Options{Dir: dir, Registry: reg, Version: "novrad test", Ready: func(string) { close(ready) }})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("the service did not start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("the service ended with %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("the service did not stop")
		}
	})
	return exits
}

// novra service is novrad, for where there is room for one program; and
// NOVRA_DIR names the directory every command uses when none is named, as
// a router's service and its command line share one in /etc.
func TestServiceCommand(t *testing.T) {
	dir := shortDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	logged := &syncBuffer{}
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"service", "-dir", dir}, strings.NewReader(""), io.Discard, logged) }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if status, out, _ := execute("", "status", "-dir", dir); status == 0 && out == "idle: nothing is connected\n" {
			break
		}
		select {
		case status := <-done:
			t.Fatalf("novra service ended with %d:\n%s", status, logged.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("novra service does not answer:\n%s", logged.String())
		}
	}
	if status, out, _ := execute("", "status", "-dir", dir, "-json"); status != 0 || !strings.Contains(out, `"version": "novra `) {
		t.Errorf("status -json: %d %s", status, out)
	}

	t.Setenv(store.DirVariable, dir)
	if status, out, _ := execute("", "status"); status != 0 || out != "idle: nothing is connected\n" {
		t.Errorf("status with %s=%s: %d %q", store.DirVariable, dir, status, out)
	}
	if status, _, stderr := execute("", "settings", "set", "socks5.listen", "off"); status != 0 {
		t.Errorf("settings set with %s: %s", store.DirVariable, stderr)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "settings.json")); err != nil || !strings.Contains(string(b), `"listen": "off"`) {
		t.Errorf("the settings in %s: %s, %v", dir, b, err)
	}

	// A service that is told something it does not know says so.
	if status, _, stderr := execute("", "service", "-daemon"); status != 2 || !strings.HasSuffix(stderr, "novra: there is no option -daemon\n") {
		t.Errorf("service -daemon: %d %s", status, stderr)
	}
	cancel()
	select {
	case status := <-done:
		if status != 0 {
			t.Errorf("novra service ended with %d:\n%s", status, logged.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("novra service did not stop")
	}
}

// Where the user has no engine of their own, the commands turn to the
// system's, as the app installs it; never when a directory is named.
func TestTheSystemsEngine(t *testing.T) {
	system := shortDir(t)
	socket := filepath.Join(system, "s.sock")
	defer func(was string) { service.SystemSocket = was }(service.SystemSocket)
	service.SystemSocket = socket

	if status, _, stderr := execute("", "status"); status == 0 || !strings.Contains(stderr, "nor at "+socket) {
		t.Errorf("status with no engine anywhere: %d %s", status, stderr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	logged := &syncBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"service", "-dir", filepath.Join(system, "data"), "-socket", socket}, strings.NewReader(""), io.Discard, logged)
	}()
	defer func() {
		cancel()
		<-done
	}()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if status, out, _ := execute("", "status"); status == 0 && out == "idle: nothing is connected\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the system's engine is not reached:\n%s", logged.String())
		}
	}
	link, err := config.EncodeLink(testpeer.ExitsProfile("warp", "a"))
	if err != nil {
		t.Fatal(err)
	}
	if status, out, stderr := execute("", "profile", "add", link); status != 0 || out != "warp\n" {
		t.Fatalf("profile add: %d %q %s", status, out, stderr)
	}
	if _, err := os.Stat(filepath.Join(system, "data", "profiles", "warp.json")); err != nil {
		t.Errorf("the profile is not in the system's engine's store: %v", err)
	}
	// A directory named is that directory's, engine or not.
	if status, out, _ := execute("", "profile", "list", "-dir", shortDir(t)); status != 0 || out != "" {
		t.Errorf("profile list -dir: %d %q", status, out)
	}
	t.Setenv(store.DirVariable, shortDir(t))
	if status, _, _ := execute("", "status"); status == 0 {
		t.Error("status with NOVRA_DIR reached the system's engine")
	}
}

// syncBuffer is a buffer two goroutines may use.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestUpAndDown(t *testing.T) {
	dir := shortDir(t)
	// Settings and profiles are in place before the service starts, put
	// there by the same commands.
	for _, set := range [][2]string{
		{"socks5.listen", "127.0.0.1:0"}, {"health.targets", `["health.test:443"]`},
		{"routing.rules", `[{"domain_suffix":["blocked.test"],"action":"block"}]`},
	} {
		if status, _, stderr := execute("", "settings", "set", "-dir", dir, set[0], set[1]); status != 0 {
			t.Fatal(stderr)
		}
	}
	for _, p := range []config.Profile{testpeer.ExitsProfile("first", "a", "b"), testpeer.ExitsProfile("second", "c")} {
		link, _ := config.EncodeLink(p)
		if status, _, stderr := execute("", "profile", "add", "-dir", dir, link); status != 0 {
			t.Fatal(stderr)
		}
	}

	// With no service, what needs one says so, and how to get one.
	for _, args := range [][]string{{"up", "-dir", dir, "first"}, {"status", "-dir", dir}, {"down", "-dir", dir}, {"log", "-dir", dir}} {
		status, _, stderr := execute("", args...)
		if status != 1 || !strings.Contains(stderr, "novrad is not running") || !strings.Contains(stderr, "novra connect <profile>") {
			t.Errorf("novra %s without novrad: status %d, %s", args[0], status, stderr)
		}
	}

	exits := novrad(t, dir)
	if status, out, _ := execute("", "status", "-dir", dir); status != 0 || out != "idle: nothing is connected\n" {
		t.Errorf("status: %d %q", status, out)
	}
	if status, _, stderr := execute("", "down", "-dir", dir); status != 0 {
		t.Errorf("down while idle: %d %s", status, stderr)
	}

	// Up: the log of the attempt as it goes, and then where it stands.
	exits.Break("a", true)
	status, out, stderr := execute("", "up", "-dir", dir, "first")
	if status != 0 || !regexp.MustCompile(`^connected: First \(first\) over fake-b > direct, socks5 127\.0\.0\.1:\d+\n$`).MatchString(out) {
		t.Fatalf("up: status %d, %q, %s", status, out, stderr)
	}
	if !strings.Contains(stderr, `WARN chain failed chain=0 err="chain: exit \"fake\": a is broken"`) {
		t.Errorf("the log of the attempt:\n%s", stderr)
	}
	// Up again is where it stands, at once.
	if status, again, _ := execute("", "up", "-dir", dir, "first"); status != 0 || again != out {
		t.Errorf("up while up: status %d, %q", status, again)
	}
	status, out, _ = execute("", "status", "-dir", dir)
	if status != 0 || !strings.HasPrefix(out, "connected: First (first) over fake-b > direct, socks5 127.0.0.1:") ||
		!strings.Contains(out, "\nstreams: 0 opened, 0 failed; 0 B sent, 0 B received\n") {
		t.Errorf("status while up: %d\n%s", status, out)
	}
	// The routing rules of the settings are the service's: what they
	// refuse is refused by its proxy, and counted.
	proxy := regexp.MustCompile(`socks5 (\S+)\n`).FindStringSubmatch(out)
	if proxy == nil {
		t.Fatalf("the proxy's address is not in the status:\n%s", out)
	}
	conn, err := net.Dial("tcp", proxy[1])
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write(append(append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len("www.blocked.test"))}, "www.blocked.test"...), 1, 187))
	reply := make([]byte, 12)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[3] != byte(transport.DialNotAllowed) {
		t.Errorf("a destination the rules refuse: %v, %v", reply, err)
	}
	conn.Close()
	if _, out, _ = execute("", "status", "-dir", dir); !strings.Contains(out, "\nrouting: 0 reached directly, 1 refused\n") {
		t.Errorf("status after a refusal:\n%s", out)
	}
	var asJSON struct {
		State, Profile, Chain, Version string
	}
	if _, out, _ = execute("", "status", "-dir", dir, "-json"); json.Unmarshal([]byte(out), &asJSON) != nil ||
		asJSON.State != "connected" || asJSON.Profile != "first" || asJSON.Version != "novrad test" {
		t.Errorf("status -json:\n%s", out)
	}
	// What connected is remembered where the service keeps its things.
	if raw, err := os.ReadFile(filepath.Join(dir, "memory.json")); err != nil || !strings.Contains(string(raw), testpeer.ExitsProfile("first", "a", "b").Chains[1].Digest()) {
		t.Errorf("the memory: %s, %v", raw, err)
	}

	// The connection measured, against a stand-in for the speed test's
	// server; a faster way is for WARP over MASQUE alone.
	speed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Meta-Colo", "TST")
		switch r.URL.Path {
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			w.Write(make([]byte, n))
		case "/__up":
			io.Copy(io.Discard, r.Body)
		}
	}))
	defer speed.Close()
	exits.Forward("speed.test:80", speed.Listener.Addr().String())
	status, out, stderr = execute("", "speed", "-dir", dir, "-url", "http://speed.test")
	if status != 0 || !regexp.MustCompile(`^over fake-b > direct, to http://speed\.test \(TST\)\nlatency \d+ ms, jitter \d+ ms\ndown  [\d.]+ Mbit/s \([\d.]+ MB\)\nup    [\d.]+ Mbit/s \([\d.]+ MB\)\n$`).MatchString(out) {
		t.Errorf("speed: status %d, %q, %s", status, out, stderr)
	}
	if status, _, stderr := execute("", "faster", "-dir", dir); status != 1 || !strings.Contains(stderr, "only for WARP over MASQUE") {
		t.Errorf("faster for the stand-in exit: status %d, %s", status, stderr)
	}

	// Another profile takes the place of the one that is up.
	if status, out, stderr := execute("", "up", "-dir", dir, "second"); status != 0 || !strings.HasPrefix(out, "connected: Second (second) over fake-c > direct") {
		t.Fatalf("up with another profile: status %d, %q, %s", status, out, stderr)
	}
	if n := exits.Open(); n != 1 {
		t.Errorf("%d exits are open", n)
	}

	// One that cannot connect fails with the reasons, and leaves nothing
	// up.
	if status, _, stderr := execute("", "down", "-dir", dir); status != 0 {
		t.Fatalf("down: %d %s", status, stderr)
	}
	exits.Break("c", true)
	status, out, stderr = execute("", "up", "-dir", dir, "second")
	if status != 1 || out != "" || !strings.HasSuffix(stderr, "novra: no chain could connect: chain 0: chain: exit \"fake\": c is broken\n") {
		t.Errorf("up with a broken profile: status %d, %q\n%s", status, out, stderr)
	}
	if status, out, _ := execute("", "status", "-dir", dir); status != 0 || !strings.HasPrefix(out, "failed: Second (second): no chain could connect") {
		t.Errorf("status after a failure: %d %q", status, out)
	}
	if status, _, stderr := execute("", "up", "-dir", dir, "nope"); status != 1 || !strings.Contains(stderr, "no such profile") {
		t.Errorf("up with no such profile: status %d, %s", status, stderr)
	}

	// With -keep-trying it waits for the profile to be mended.
	go func() {
		time.Sleep(300 * time.Millisecond)
		exits.Break("c", false)
	}()
	if status, out, stderr := execute("", "up", "-dir", dir, "-keep-trying", "second"); status != 0 || !strings.HasPrefix(out, "connected: Second") || !strings.Contains(stderr, "INFO trying again") {
		t.Errorf("up -keep-trying: status %d, %q\n%s", status, out, stderr)
	}

	// The log follows until it is stopped.
	ctx, cancel := context.WithCancel(context.Background())
	var followed lockedOutput
	logDone := make(chan int, 1)
	go func() {
		logDone <- run(ctx, []string{"log", "-dir", dir}, strings.NewReader(""), &followed, io.Discard)
	}()
	waitFor(t, func() bool { return strings.Contains(followed.String(), "connected: Second") })
	if status, _, stderr := execute("", "down", "-dir", dir); status != 0 {
		t.Fatalf("down: %d %s", status, stderr)
	}
	waitFor(t, func() bool { return strings.Contains(followed.String(), "idle: nothing is connected") })
	cancel()
	if status := <-logDone; status != 0 || !strings.Contains(followed.String(), "disconnecting: Second (second)") {
		t.Errorf("log: status %d\n%s", status, followed.String())
	}
	if n := exits.Open(); n != 0 {
		t.Errorf("%d exits are open after down", n)
	}

	for name, args := range map[string][]string{"no profile": {"up"}, "two profiles": {"up", "a", "b"}, "down what": {"down", "now"}, "status of what": {"status", "x"}} {
		if status, _, _ := execute("", args...); status != 2 {
			t.Errorf("%s: status %d", name, status)
		}
	}
}

// lockedOutput is a buffer two goroutines may use.
type lockedOutput struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedOutput) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedOutput) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func waitFor(t *testing.T, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("waited ten seconds")
		}
	}
}

// The service connects the profile its settings name when it starts, and
// keeps at it.
func TestConnectOnStart(t *testing.T) {
	dir := shortDir(t)
	for _, set := range [][2]string{{"socks5.listen", "127.0.0.1:0"}, {"health.targets", `[]`}, {"connect_on_start", "first"}} {
		if status, _, stderr := execute("", "settings", "set", "-dir", dir, set[0], set[1]); status != 0 {
			t.Fatal(stderr)
		}
	}
	link, _ := config.EncodeLink(testpeer.ExitsProfile("first", "a"))
	execute("", "profile", "add", "-dir", dir, link)
	novrad(t, dir)
	waitFor(t, func() bool {
		_, out, _ := execute("", "status", "-dir", dir)
		return strings.HasPrefix(out, "connected: First (first) over fake-a > direct")
	})
	// A second service on the same directory is told the first is there.
	err := service.Run(context.Background(), service.Options{Dir: dir, Registry: transport.NewRegistry()})
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("a second service: %v", err)
	}
}

// novra connect runs the same engine in the terminal: a profile by link or
// by its ID in the store, the proxy, the memory of what connected.
func TestConnectInThisTerminal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := shortDir(t)
	w := testpeer.StartWARP(t)
	status, link, stderr := execute("", "warp", "register", "-api", w.API)
	if status != 0 {
		t.Fatalf("warp register: %d %s", status, stderr)
	}
	link = strings.TrimSpace(link)
	if status, out, stderr := execute("", "profile", "add", "-dir", dir, link); status != 0 || out != "warp\n" {
		t.Fatalf("profile add: %d %s", status, stderr)
	}

	// connect runs until it is stopped; what it logs says where the
	// proxy is.
	connect := func(args ...string) (stop func() (int, string), proxy string) {
		t.Helper()
		cctx, cancel := context.WithCancel(ctx)
		var logged lockedOutput
		done := make(chan int, 1)
		go func() { done <- run(cctx, args, strings.NewReader(""), io.Discard, &logged) }()
		address := regexp.MustCompile(`msg=connected profile=WARP chain="([^"]+)" socks5=(\S+)`)
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
			if m := address.FindStringSubmatch(logged.String()); m != nil {
				proxy = m[2]
				break
			}
			select {
			case status := <-done:
				t.Fatalf("novra %v ended with %d:\n%s", args, status, logged.String())
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("novra %v did not connect:\n%s", args, logged.String())
			}
		}
		return func() (int, string) {
			cancel()
			return <-done, logged.String()
		}, proxy
	}
	fetch := func(proxy string) {
		t.Helper()
		conn, err := net.Dial("tcp", proxy)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		conn.Write([]byte{5, 1, 0, 5, 1, 0, 1, 10, 9, 0, 1, 0, 80})
		reply := make([]byte, 12)
		if _, err := io.ReadFull(conn, reply); err != nil || reply[3] != 0 {
			t.Fatalf("the proxy's answer: %v, %v", reply, err)
		}
		fmt.Fprint(conn, "GET / HTTP/1.0\r\n\r\n")
		page, _ := io.ReadAll(conn)
		if !strings.HasSuffix(string(page), testpeer.Body) {
			t.Errorf("%d bytes through the proxy", len(page))
		}
	}

	// By link, on a port of the system's choosing.
	stop, proxy := connect("connect", "-dir", dir, "-listen", "127.0.0.1:0", link)
	fetch(proxy)
	status, logged := stop()
	if status != 0 || !strings.Contains(logged, `chain="warp-wg > direct"`) {
		t.Errorf("connect by link: status %d\n%s", status, logged)
	}
	// What connected is noted in the store, for next time.
	p, _ := config.DecodeLink(link)
	if raw, err := os.ReadFile(filepath.Join(dir, "memory.json")); err != nil || !strings.Contains(string(raw), p.Chains[0].Digest()) {
		t.Errorf("the memory: %s, %v", raw, err)
	}

	// By the profile's ID, with the proxy where the settings put it, and
	// with a password.
	free, _ := net.Listen("tcp", "127.0.0.1:0")
	address := free.Addr().String()
	free.Close()
	if status, _, stderr := execute("", "settings", "set", "-dir", dir, "socks5.listen", address); status != 0 {
		t.Fatal(stderr)
	}
	stop, proxy = connect("connect", "-dir", dir, "warp")
	if proxy != address {
		t.Errorf("the proxy is on %s, the settings say %s", proxy, address)
	}
	fetch(proxy)
	if status, logged := stop(); status != 0 {
		t.Errorf("connect by ID: status %d\n%s", status, logged)
	}

	// A profile that cannot connect ends the program, with the reasons.
	broken := testpeer.ExitsProfile("broken", "a") // an exit this program does not have
	blink, _ := config.EncodeLink(broken)
	status, _, stderr = execute("", "connect", "-dir", dir, "-listen", "127.0.0.1:0", blink)
	if status != 1 || !strings.Contains(stderr, "no chain could connect") || !strings.Contains(stderr, `unknown stage: exit "fake"`) {
		t.Errorf("connect with a profile that cannot: status %d\n%s", status, stderr)
	}
	// Neither a link, nor a file, nor a profile.
	if status, _, stderr := execute("", "connect", "-dir", dir, "nothing"); status != 1 || !strings.Contains(stderr, "nothing") {
		t.Errorf("connect with nothing of the kind: status %d\n%s", status, stderr)
	}
}

// novra route import reads an Xray routing, and novra geo tells of the
// lists the rules read.
func TestRouteImportAndGeo(t *testing.T) {
	dir := shortDir(t)
	xray := filepath.Join(dir, "config.json")
	if err := os.WriteFile(xray, []byte(`{"routing": {"domainStrategy": "IPIfNonMatch", "rules": [
	  {"type": "field", "domain": ["geosite:cn", "baidu"], "outboundTag": "direct"},
	  {"type": "field", "ip": ["geoip:cn"], "outboundTag": "direct"},
	  {"type": "field", "domain": ["domain:work.example"], "outboundTag": "office"},
	  {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, _, stderr := execute("", "route", "import", "-dir", dir, "-outbound", "office=nowhere", xray); status != 1 || !strings.Contains(stderr, `no profile "nowhere"`) {
		t.Errorf("an outbound to no profile: %d %s", status, stderr)
	}
	status, out, stderr := execute("", "route", "import", "-dir", dir, xray)
	if status != 0 || !strings.Contains(out, "warning: rule 4 is left out") || !strings.Contains(out, `"keyword:baidu"`) || strings.Contains(out, "settings") {
		t.Errorf("import: %d %s %s", status, out, stderr)
	}
	if status, out, stderr := execute("", "route", "import", "-dir", dir, "-apply", xray); status != 0 || !strings.Contains(out, "next connection") {
		t.Errorf("import -apply: %d %s %s", status, out, stderr)
	}
	status, out, stderr = execute("", "route", "-dir", dir, "www.baidu.com", "114.114.114.114", "git.work.example:22", "example.com")
	want := "tcp www.baidu.com:443: direct (rule 1)\ntcp 114.114.114.114:443: direct (rule 2)\ntcp git.work.example:22: tunnel (rule 3)\ntcp example.com:443: tunnel (default)\n"
	if status != 0 || out != want {
		t.Errorf("after the import: %d\n%s%s", status, out, stderr)
	}
	status, out, stderr = execute("", "geo", "info", "-dir", dir)
	if status != 0 || !strings.Contains(out, "geosite: built in,") || !strings.Contains(out, "geoip: built in,") || !strings.Contains(out, " ir ") {
		t.Errorf("geo info: %d %s %s", status, out, stderr)
	}
	for name, c := range map[string]struct {
		args   []string
		status int
		reason string
	}{
		"no such kind":       {[]string{"geo", "update", "-dir", dir, "geofoo"}, 1, `"geofoo" is not geosite or geoip`},
		"no geo command":     {[]string{"geo", "remove"}, 2, `there is no command "geo remove"`},
		"not json":           {[]string{"route", "import", "-dir", dir, "-"}, 2, "is not JSON"},
		"a bad outbound tag": {[]string{"route", "import", "-dir", dir, "-outbound", "office", xray}, 2, "TAG=PROFILE"},
	} {
		status, _, stderr := execute("not json", c.args...)
		if status != c.status || !strings.Contains(stderr, c.reason) {
			t.Errorf("%s: status %d, %s", name, status, stderr)
		}
	}
}
