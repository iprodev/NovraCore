// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
)

// service is an engine with a store and its control API, for a test.
type service struct {
	socket string
	store  *store.Store
	exits  *testpeer.Exits
	srv    *Server
}

// socketDir returns a directory for a socket with a short path: a test's
// own temporary directory can be longer than a socket's path may be.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "nv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func start(t *testing.T) *service {
	t.Helper()
	return startWith(t, nil)
}

// startWith starts a service whose server asks admit about every
// connection.
func startWith(t *testing.T, admit func(net.Conn) (Access, error)) *service {
	t.Helper()
	exits := testpeer.NewExits()
	reg := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exits.Spec()} {
		if err := reg.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(filepath.Join(socketDir(t), "data"))
	if err != nil {
		t.Fatal(err)
	}
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{"health.test:443"}
	if err := st.PutSettings(settings); err != nil {
		t.Fatal(err)
	}
	eng := engine.New(engine.Config{Registry: reg, Memory: st, GeoDir: filepath.Join(st.Dir(), "geo")})
	socket := filepath.Join(st.Dir(), "novrad.sock")
	ln, err := Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	go func() { eng.Run(ctx); done <- struct{}{} }()
	srv := &Server{Engine: eng, Store: st, Version: "novrad test", Admit: admit, Agent: "Novra/9.9.9 (test)"}
	go func() {
		srv.Serve(ctx, ln)
		done <- struct{}{}
	}()
	t.Cleanup(func() {
		cancel()
		for range 2 {
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("the service did not stop")
			}
		}
	})
	return &service{socket: socket, store: st, exits: exits, srv: srv}
}

func (s *service) client(t *testing.T) *Client {
	t.Helper()
	c, err := Dial(context.Background(), s.socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// codeOf returns the code of an API error, or 0.
func codeOf(err error) int {
	var api *Error
	if errors.As(err, &api) {
		return api.Code
	}
	return 0
}

func TestProfilesAndSettings(t *testing.T) {
	ctx := context.Background()
	s := start(t)
	c := s.client(t)

	var list []ProfileSummary
	if err := c.Call(ctx, MethodProfilesList, nil, &list); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("the profiles of a new store: %v, %v", list, err)
	}
	// A link is stored under its ID; a second one like it under the next
	// that is free, unless it is to replace the first or is given a name
	// of its own.
	link, err := config.EncodeLink(testpeer.ExitsProfile("warp", "a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	var imported ImportResult
	for i, want := range []string{"warp", "warp-2"} {
		if err := c.Call(ctx, MethodProfilesImport, ImportParams{Link: link}, &imported); err != nil || imported.ID != want || imported.Name != "Warp" {
			t.Fatalf("import %d: %+v, %v", i, imported, err)
		}
	}
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{Link: link, Replace: true}, &imported); err != nil || imported.ID != "warp" {
		t.Errorf("import to replace: %+v, %v", imported, err)
	}
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{Link: " “" + link + "”\n", ID: "home"}, &imported); err != nil || imported.ID != "home" {
		t.Errorf("import under another ID, in a phone's quotation marks: %+v, %v", imported, err)
	}
	if err := c.Call(ctx, MethodProfilesList, nil, &list); err != nil || len(list) != 3 || list[0].ID != "home" || list[1].ID != "warp" ||
		strings.Join(list[1].Chains, ", ") != "fake > direct, fake > direct" {
		t.Errorf("profiles %+v, %v", list, err)
	}
	// A summary has no keys in it; the profile itself has everything.
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), `"name":"a"`) {
		t.Errorf("a summary with options in it: %s", raw)
	}
	var p config.Profile
	if err := c.Call(ctx, MethodProfilesGet, IDParams{ID: "warp"}, &p); err != nil || p.ID != "warp" || len(p.Chains) != 2 ||
		!strings.Contains(string(p.Chains[0].Exit.Options), `"name":"a"`) {
		t.Errorf("profile %+v, %v", p, err)
	}

	// Put, and delete.
	p.ID, p.Name = "mine", "Mine"
	if err := c.Call(ctx, MethodProfilesPut, PutParams{Profile: p}, &imported); err != nil || imported.ID != "mine" {
		t.Errorf("put: %+v, %v", imported, err)
	}
	if err := c.Call(ctx, MethodProfilesPut, PutParams{Profile: p}, nil); codeOf(err) != CodeExists {
		t.Errorf("put again: %v", err)
	}
	if err := c.Call(ctx, MethodProfilesPut, PutParams{Profile: p, Replace: true}, nil); err != nil {
		t.Errorf("put to replace: %v", err)
	}
	if err := c.Call(ctx, MethodProfilesDelete, IDParams{ID: "mine"}, nil); err != nil {
		t.Errorf("delete: %v", err)
	}

	// Settings.
	var settings config.Settings
	if err := c.Call(ctx, MethodSettingsGet, nil, &settings); err != nil || settings.SOCKS5.Listen != "127.0.0.1:0" {
		t.Fatalf("settings %+v, %v", settings, err)
	}
	settings.ConnectOnStart = "warp"
	if err := c.Call(ctx, MethodSettingsPut, SettingsParams{Settings: settings}, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.store.Settings(); got.ConnectOnStart != "warp" {
		t.Errorf("stored settings %+v", got)
	}

	// What goes wrong has a code.
	for name, call := range map[string]struct {
		method string
		params any
		code   int
	}{
		"a profile that is not there":  {MethodProfilesGet, IDParams{ID: "nope"}, CodeNotFound},
		"deleting one that is not":     {MethodProfilesDelete, IDParams{ID: "nope"}, CodeNotFound},
		"connecting one that is not":   {MethodConnect, ConnectParams{Profile: "nope"}, CodeNotFound},
		"a link that is none":          {MethodProfilesImport, ImportParams{Link: "novra://???"}, CodeInvalid},
		"an ID that is none":           {MethodProfilesImport, ImportParams{Link: link, ID: "My Profile"}, CodeInvalid},
		"a profile that is none":       {MethodProfilesPut, PutParams{}, CodeInvalid},
		"settings that are none":       {MethodSettingsPut, SettingsParams{}, CodeInvalid},
		"a method that is not there":   {"engine.reboot", nil, CodeNoMethod},
		"a parameter nobody knows":     {MethodConnect, map[string]any{"profile": "warp", "fast": true}, CodeInvalidParams},
		"parameters of the wrong kind": {MethodProfilesGet, []string{"warp"}, CodeInvalidParams},
	} {
		if err := c.Call(ctx, call.method, call.params, nil); codeOf(err) != call.code {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestConnectOverTheAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := start(t)
	c := s.client(t)
	if err := s.store.PutProfile(testpeer.ExitsProfile("warp", "a", "b"), false); err != nil {
		t.Fatal(err)
	}
	status, err := c.Status(ctx)
	if err != nil || status.State != engine.StateIdle || status.StateName != "idle" || status.Version != "novrad test" || strings.HasPrefix(status.Kernel, "Linux ") != (runtime.GOOS == "linux") {
		t.Fatalf("status %+v, %v", status, err)
	}
	// Disconnecting what is down is no failure.
	if err := c.Call(ctx, MethodDisconnect, nil, nil); err != nil {
		t.Errorf("disconnecting while idle: %v", err)
	}

	// A subscriber is told the state as it is, and then every change.
	watcher := s.client(t)
	if now, err := watcher.Subscribe(ctx); err != nil || now.State != engine.StateIdle {
		t.Fatalf("subscribing: %+v, %v", now, err)
	}
	s.exits.Break("a", true)
	if err := c.Call(ctx, MethodConnect, ConnectParams{Profile: "warp"}, nil); err != nil {
		t.Fatal(err)
	}
	var states, logs []string
	for len(states) < 2 {
		select {
		case u, ok := <-watcher.Events():
			if !ok {
				t.Fatal("the subscription ended")
			}
			if u.Status != nil {
				// A status also comes when the chains being tried
				// change; the states are what is checked.
				if len(states) == 0 || states[len(states)-1] != u.Status.State.String() {
					states = append(states, u.Status.State.String())
				}
				status.Status = *u.Status
			}
			if u.Log != nil {
				var record struct{ Msg string }
				json.Unmarshal(u.Log, &record)
				logs = append(logs, record.Msg)
			}
		case <-ctx.Done():
			t.Fatalf("saw only %v", states)
		}
	}
	if strings.Join(states, " ") != "connecting connected" || status.Chain != "fake-b > direct" || status.Profile != "warp" || status.SOCKS5 == "" {
		t.Errorf("states %v, status %+v", states, status.Status)
	}
	if !slices.Contains(logs, "chain failed") {
		t.Errorf("log %v", logs)
	}
	// The same from a plain question.
	if status, err = c.Status(ctx); err != nil || status.State != engine.StateConnected || status.Chain != "fake-b > direct" {
		t.Errorf("status %+v, %v", status, err)
	}
	// What connected is remembered in the store.
	if got := s.store.Recall("warp", ""); got != testpeer.ExitsProfile("warp", "a", "b").Chains[1].Digest() {
		t.Errorf("remembered %q", got)
	}

	// Connected, connecting again is a switch, which connects anew; a
	// deleted profile stays up.
	if err := c.Call(ctx, MethodConnect, ConnectParams{Profile: "warp"}, nil); err != nil {
		t.Errorf("connecting twice: %v", err)
	}
	for status, _ = c.Status(ctx); status.State != engine.StateConnected; status, _ = c.Status(ctx) {
		if ctx.Err() != nil {
			t.Fatalf("after the switch: %+v", status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := c.Call(ctx, MethodProfilesDelete, IDParams{ID: "warp"}, nil); err != nil {
		t.Fatal(err)
	}
	if status, _ := c.Status(ctx); status.State != engine.StateConnected {
		t.Errorf("after deleting the profile that is connected: %+v", status)
	}
	if err := c.Call(ctx, MethodDisconnect, nil, nil); err != nil {
		t.Fatal(err)
	}
	if status, _ := c.Status(ctx); status.State != engine.StateIdle {
		t.Errorf("after disconnecting: %+v", status)
	}
	if n := s.exits.Open(); n != 0 {
		t.Errorf("%d stages are open", n)
	}
}

// The wire itself: one JSON object to a line, as any client would write
// it.
func TestTheWire(t *testing.T) {
	s := start(t)
	conn, err := net.Dial("unix", s.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	lines := bufio.NewReader(conn)
	ask := func(line string) map[string]any {
		t.Helper()
		if _, err := fmt.Fprintln(conn, line); err != nil {
			t.Fatal(err)
		}
		answer, err := lines.ReadString('\n')
		if err != nil {
			t.Fatalf("after %s: %v", line, err)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(answer), &out); err != nil || out["jsonrpc"] != "2.0" {
			t.Fatalf("the answer to %s: %s", line, answer)
		}
		return out
	}
	code := func(answer map[string]any) int {
		e, _ := answer["error"].(map[string]any)
		n, _ := e["code"].(float64)
		return int(n)
	}

	got := ask(`{"jsonrpc":"2.0","id":1,"method":"engine.status"}`)
	if result, _ := got["result"].(map[string]any); got["id"] != float64(1) || result["state"] != "idle" || result["version"] != "novrad test" {
		t.Errorf("status over the wire: %v", got)
	}
	// An ID comes back as it was sent, whatever it is.
	if got := ask(`{"jsonrpc":"2.0","id":"seven","method":"profiles.list","params":{}}`); got["id"] != "seven" || fmt.Sprint(got["result"]) != "[]" {
		t.Errorf("an ID that is a string: %v", got)
	}
	// A method with nothing to say answers with an empty object.
	if got := ask(`{"jsonrpc":"2.0","id":2,"method":"engine.disconnect"}`); fmt.Sprint(got["result"]) != "map[]" || got["error"] != nil {
		t.Errorf("a method with no result: %v", got)
	}
	for name, c := range map[string]struct {
		line string
		code int
	}{
		"not JSON":             {`{"jsonrpc":`, CodeParse},
		"another protocol":     {`{"jsonrpc":"1.0","id":3,"method":"engine.status"}`, CodeInvalidRequest},
		"no method":            {`{"jsonrpc":"2.0","id":4}`, CodeInvalidRequest},
		"a batch":              {`[{"jsonrpc":"2.0","id":5,"method":"engine.status"}]`, CodeParse},
		"a method nobody has":  {`{"jsonrpc":"2.0","id":6,"method":"nope"}`, CodeNoMethod},
		"parameters that fail": {`{"jsonrpc":"2.0","id":7,"method":"profiles.get","params":{"id":"nope"}}`, CodeNotFound},
	} {
		if got := ask(c.line); code(got) != c.code {
			t.Errorf("%s: %v", name, got)
		}
	}
	// A request without an ID gets no answer; the next one does.
	fmt.Fprintln(conn, `{"jsonrpc":"2.0","method":"engine.status"}`)
	fmt.Fprintln(conn)
	if got := ask(`{"jsonrpc":"2.0","id":8,"method":"engine.status"}`); got["id"] != float64(8) {
		t.Errorf("after a notification: %v", got)
	}
	// A message longer than any of ours ends the connection, with a word.
	fmt.Fprintln(conn, `{"jsonrpc":"2.0","id":9,"method":"`+strings.Repeat("x", maxMessage)+`"}`)
	answer, _ := lines.ReadString('\n')
	if !strings.Contains(answer, "too long") {
		t.Errorf("after a message that is too long: %q", answer)
	}
	if _, err := lines.ReadString('\n'); err == nil {
		t.Error("the connection is still open")
	}
}

func TestTheSocket(t *testing.T) {
	dir := socketDir(t)
	path := filepath.Join(dir, "novrad.sock")
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	// For its owner alone.
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Errorf("the socket has mode %v, %v", info.Mode(), err)
		}
	}
	// One engine to a socket: a second is told the first is there.
	if _, err := Listen(path); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("a second listener: %v", err)
	}
	// A socket file nobody answers on was left behind, and is replaced.
	// (Closing a listener removes its file; a process that is killed
	// does not get to.)
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the socket file is gone: %v", err)
	}
	again, err := Listen(path)
	if err != nil {
		t.Fatalf("with a socket file left behind: %v", err)
	}
	again.Close()

	// Nothing to connect to is said in so many words.
	if _, err := Dial(context.Background(), filepath.Join(dir, "nobody.sock")); !errors.Is(err, ErrNoEngine) {
		t.Errorf("dialling where no engine is: %v", err)
	}
	if _, err := Listen(filepath.Join(dir, strings.Repeat("long", 30), "novrad.sock")); err == nil || !strings.Contains(err.Error(), "characters") {
		t.Errorf("a path too long for a socket: %v", err)
	}
}

// When the engine goes away, its clients are told.
func TestTheEngineGoesAway(t *testing.T) {
	st, err := store.Open(filepath.Join(socketDir(t), "data"))
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(engine.Config{Registry: transport.NewRegistry()})
	ln, err := Listen(filepath.Join(st.Dir(), "novrad.sock"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		(&Server{Engine: eng, Store: st}).Serve(ctx, ln)
		close(done)
	}()
	go eng.Run(ctx)
	c, err := Dial(ctx, filepath.Join(st.Dir(), "novrad.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Subscribe(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
	select {
	case _, open := <-c.Events():
		for open {
			_, open = <-c.Events()
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the subscription did not end")
	}
	if _, err := c.Status(context.Background()); err == nil {
		t.Error("a call to an engine that is gone was answered")
	}
}

// A WARP profile can be made over the API: a device is registered and the
// profile stored, under a name that is free; and a stored profile can be
// had back as a link.
func TestWARPRegisterAndLink(t *testing.T) {
	ctx := context.Background()
	api := testpeer.StartWARP(t)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st, WARP: &warp.Client{BaseURL: api.API}}
	call := func(method string, params, result any) error {
		t.Helper()
		raw, _ := json.Marshal(params)
		got, err := s.Call(ctx, method, raw)
		if err != nil || result == nil {
			return err
		}
		raw, _ = json.Marshal(got)
		return json.Unmarshal(raw, result)
	}

	var made ImportResult
	if err := call(MethodWARPRegister, WARPParams{}, &made); err != nil || made.ID != "warp" || made.Name != "WARP" {
		t.Fatalf("the first profile: %+v, %v", made, err)
	}
	if err := call(MethodWARPRegister, WARPParams{MASQUEFirst: true, Name: "Second"}, &made); err != nil || made.ID != "warp-2" || made.Name != "Second" {
		t.Fatalf("the second profile: %+v, %v", made, err)
	}
	first, err := st.Profile("warp")
	if err != nil {
		t.Fatal(err)
	}
	second, _ := st.Profile("warp-2")
	if len(first.Chains) != 3 || first.Chains[0].Exit.Type != "warp-wg" || len(second.Chains) != 3 || second.Chains[0].Exit.Type != "warp-masque" {
		t.Errorf("the chains: %v, %v", Summary(first).Chains, Summary(second).Chains)
	}
	// The stand-in's API is not Cloudflare's, and the profile says where
	// its device is known.
	if !strings.Contains(string(first.Chains[0].Exit.Options), api.API) {
		t.Errorf("the profile does not name its API: %s", first.Chains[0].Exit.Options)
	}

	var link LinkResult
	if err := call(MethodProfilesLink, IDParams{ID: "warp"}, &link); err != nil {
		t.Fatal(err)
	}
	if short, _ := config.EncodeShortLink(first); link.Link != short {
		t.Errorf("the link is not the short one: %d characters, not %d", len(link.Link), len(short))
	}
	back, err := config.DecodeLink(link.Link)
	if err != nil || back.ID != "warp" || len(back.Chains) != 3 {
		t.Fatalf("the link does not hold the profile: %+v, %v", Summary(back), err)
	}
	var stored, linked map[string]any
	json.Unmarshal(first.Chains[0].Exit.Options, &stored)
	json.Unmarshal(back.Chains[0].Exit.Options, &linked)
	if len(stored) == 0 || !reflect.DeepEqual(stored, linked) {
		t.Errorf("the link's first exit is not the profile's:\n%v\n%v", linked, stored)
	}
	if err := call(MethodProfilesLink, IDParams{ID: "missing"}, &link); codeOf(err) != CodeNotFound {
		t.Errorf("the link of a profile that is not there: %v", err)
	}

	// An API that is down is said, and nothing is stored.
	api.Down(true)
	if err := call(MethodWARPRegister, WARPParams{}, &made); err == nil {
		t.Error("a profile was made with the API down")
	}
	if list, _ := st.Profiles(); len(list) != 2 {
		t.Errorf("%d profiles after a failed registration", len(list))
	}
	// Without an engine there is nothing to check.
	if err := call(MethodCheck, nil, nil); codeOf(err) != CodeStopped {
		t.Errorf("engine.check without an engine: %v", err)
	}
}

// A way asked for is one the profile has, and on.
func TestConnectOverAWay(t *testing.T) {
	ctx := context.Background()
	s := start(t)
	c := s.client(t)
	p := testpeer.ExitsProfile("two", "a", "b")
	p.Chains[1].Off = true
	if err := s.store.PutProfile(p, false); err != nil {
		t.Fatal(err)
	}
	for _, way := range []int{-1, 1, 2} {
		if err := c.Call(ctx, MethodConnect, ConnectParams{Profile: "two", Way: &way}, nil); codeOf(err) != CodeInvalidParams {
			t.Errorf("way %d: %v", way, err)
		}
	}
	way := 0
	if err := c.Call(ctx, MethodConnect, ConnectParams{Profile: "two", Way: &way}, nil); err != nil {
		t.Fatal(err)
	}
	c.Call(ctx, MethodDisconnect, nil, nil)
}
