// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// fileServer is a server run from a configuration file the test changes.
type fileServer struct {
	*server.Server
	path string
	file *server.File
	port int // where it listens for TLS
}

func startFileServer(t *testing.T, ctx context.Context, user server.User) *fileServer {
	t.Helper()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fileServer{path: filepath.Join(dir, "config.json"), port: loopbackPort(t)}
	listen := fmt.Sprintf("127.0.0.1:%d", f.port)
	f.file = &server.File{
		Exit:     server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{{Type: server.InboundTLS, Listen: listen, Address: listen, Name: "novra.test"}},
		Users:    []server.User{user},
		State:    "state.json",
	}
	if err := f.file.WriteFile(f.path); err != nil {
		t.Fatal(err)
	}
	s, err := server.Open(f.path, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.Server = s
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.Run(sctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("the server: %v", err)
		}
	})
	time.Sleep(100 * time.Millisecond) // listening by then
	return f
}

// given has the server give its way over TLS at address, and others after.
func (f *fileServer) given(t *testing.T, address string, others ...server.Inbound) {
	t.Helper()
	f.file.Inbounds[0].Address = address
	f.file.Inbounds = append(f.file.Inbounds[:1:1], others...)
	if err := f.file.WriteFile(f.path); err != nil {
		t.Fatal(err)
	}
	if err := f.Reload(); err != nil {
		t.Fatal(err)
	}
}

func (f *fileServer) profile(t *testing.T, user string) config.Profile {
	t.Helper()
	link, err := f.UserLink(user)
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// door is another address of a server's port.
type door struct {
	address string
	came    atomic.Int32 // how many connected through it
	ln      net.Listener
	mu      sync.Mutex
	open    []net.Conn
}

func (f *fileServer) door(t *testing.T, address string) *door {
	t.Helper()
	ln, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	d := &door{address: ln.Addr().String(), ln: ln}
	t.Cleanup(d.close)
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			d.came.Add(1)
			out, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", f.port))
			if err != nil {
				in.Close()
				continue
			}
			d.mu.Lock()
			d.open = append(d.open, in, out)
			d.mu.Unlock()
			go func() { io.Copy(out, in); out.Close() }()
			go func() { io.Copy(in, out); in.Close() }()
		}
	}()
	return d
}

// close shuts the door, on those who came through it too.
func (d *door) close() {
	d.ln.Close()
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.open {
		c.Close()
	}
}

// listed are the profile's ways, as they are kept.
func listed(p config.Profile) string {
	var out []string
	for _, c := range p.Chains {
		w := c.Session.Type
		if f := c.Session.Form(); f != "" {
			w += ":" + f
		}
		var o struct{ Server string }
		json.Unmarshal(c.Session.Options, &o)
		if o.Server != "" {
			w += "@" + o.Server
		}
		if c.Off {
			w = "-" + w
		}
		if c.Old {
			w = "old " + w
		}
		out = append(out, w)
	}
	return strings.Join(out, ", ")
}

// A client connected with an older link takes up the server's ways as they
// are now, over the connection it has: what the user turned off stays off,
// the order is theirs, and another server's ways are not touched, though
// they changed too. So it does with one link of two servers, as panels
// before v0.46 gave, whether it came as it was or as a short one.
func TestTheServersWaysAreTakenUp(t *testing.T) {
	t.Run("a link", func(t *testing.T) { waysAreTakenUp(t, config.EncodeLink) })
	t.Run("a short link", func(t *testing.T) { waysAreTakenUp(t, config.EncodeShortLink) })
}

func waysAreTakenUp(t *testing.T, encode func(config.Profile) (string, error)) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer origin.Close()
	hemn, _ := server.NewUser("hemn")
	s, other := startFileServer(t, ctx, hemn), startFileServer(t, ctx, hemn)
	quic := func(port int) server.Inbound {
		a := fmt.Sprintf("127.0.0.1:%d", port)
		return server.Inbound{Type: server.InboundQUIC, Listen: a, Address: a, Name: "novra.test"}
	}
	in := s.door(t, "127.0.0.1:0")
	s.given(t, in.address, quic(loopbackPort(t)))

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// The ways of both, the other server's between; the user turned the
	// first server's QUIC off, and put it first.
	p, theirs := s.profile(t, "hemn"), other.profile(t, "hemn")
	if len(p.Chains) < 2 || len(theirs.Chains) == 0 {
		t.Fatalf("the links: %s; %s", listed(p), listed(theirs))
	}
	tls, quics := []config.Chain{}, []config.Chain{}
	for _, c := range p.Chains {
		if c.Session.Type == "quic" {
			c.Off = true
			quics = append(quics, c)
		} else {
			tls = append(tls, c)
		}
	}
	for i := range theirs.Chains {
		theirs.Chains[i].Off = true
	}
	p.Chains = append(append(append([]config.Chain{}, tls...), theirs.Chains...), quics...)
	link, err := encode(p)
	if err != nil {
		t.Fatal(err)
	}
	if p, err = config.DecodeLink(link); err != nil {
		t.Fatal(err)
	}
	if err := st.PutProfile(p, false); err != nil {
		t.Fatal(err)
	}
	p.Chains = append(append(append([]config.Chain{}, quics...), theirs.Chains...), tls...)
	if err := st.PutProfile(p, true); err != nil {
		t.Fatal(err)
	}

	// Both servers change: an SSH way more, QUIC at another port.
	sshPort, moved := loopbackPort(t), loopbackPort(t)
	ssh := server.Inbound{Type: server.InboundSSH, User: "novra", Secret: "a secret for a test", Listen: fmt.Sprintf("127.0.0.1:%d", sshPort), Address: fmt.Sprintf("127.0.0.1:%d", sshPort)}
	s.given(t, in.address, ssh, quic(moved))
	other.given(t, "127.0.0.1:1", ssh)

	eng, settings := engineWith(t, ctx, st, origin.URL)
	settings.Ways.Lanes = 1
	news := eng.Subscribe()
	defer news.Cancel()
	if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	for told := false; !told; {
		select {
		case u := <-news.C:
			told = u.Profile == p.ID
			if u.Status != nil && u.Status.State == engine.StateFailed {
				t.Fatal(u.Status.Error)
			}
		case <-ctx.Done():
			t.Fatal("nothing was told of the profile's ways")
		}
	}
	got, err := st.Profile(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	var want []config.Chain
	now := s.profile(t, "hemn")
	pick := func(kind string) {
		for _, c := range now.Chains {
			if c.Session.Type == kind {
				c.Off = kind == "quic"
				want = append(want, c)
			}
		}
	}
	pick("quic")
	want = append(want, theirs.Chains...)
	pick("tls")
	pick("ssh")
	if listed(got) != listed(config.Profile{Chains: want}) || !config.SameWays(got.Chains, want) {
		t.Errorf("the ways:\n %s, want\n %s", listed(got), listed(config.Profile{Chains: want}))
	}
	mine := slices.DeleteFunc(got.Chains, func(c config.Chain) bool { return c.Peer() != now.Chains[0].Peer() })
	if !bytes.Equal(config.WaysTag(mine), config.WaysTag(now.Chains)) {
		t.Error("asked again, the server would give the same ways again")
	}
	if n := in.came.Load(); n != 1 {
		t.Errorf("%d connections were made, not the one", n)
	}
	if body := fetchThroughSOCKS5(t, ctx, eng.Status().SOCKS5, origin.URL); string(body) != "ok" {
		t.Errorf("through the tunnel after: %q", body)
	}
}

// engineWith runs an engine that keeps what it knows in st, and returns the
// settings to connect with: target is what says a way carries traffic.
func engineWith(t *testing.T, ctx context.Context, st *store.Store, target string) (*engine.Engine, config.Settings) {
	t.Helper()
	eng := engine.New(engine.Config{Registry: builtin.Registry(), Memory: st, Network: func() string { return "wifi" }})
	ectx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { eng.Run(ectx); close(stopped) }()
	t.Cleanup(func() { stop(); <-stopped })
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{strings.TrimPrefix(target, "http://")}
	settings.Discovery.Enabled = false
	return eng, settings
}

// movedServer is a server whose profile is kept in a store, from when it
// was at the address of the door returned; it gives another address since,
// second, where nothing answers. before and both are the profile's ways,
// as kept then, and once the server has given its own.
func movedServer(t *testing.T, ctx context.Context) (s *fileServer, st *store.Store, id string, first *door, second, after, both string) {
	t.Helper()
	hemn, _ := server.NewUser("hemn")
	s = startFileServer(t, ctx, hemn)
	first = s.door(t, "127.0.0.1:0")
	s.given(t, first.address)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := s.profile(t, "hemn")
	if err := st.PutProfile(p, false); err != nil {
		t.Fatal(err)
	}
	second = fmt.Sprintf("127.0.0.1:%d", loopbackPort(t))
	s.given(t, second)
	after = listed(s.profile(t, "hemn"))
	both = after
	for w := range strings.SplitSeq(listed(p), ", ") {
		both += ", old " + w
	}
	return s, st, p.ID, first, second, after, both
}

// connectKept connects the profile kept under id, and waits until its ways
// are kept as want.
func connectKept(t *testing.T, ctx context.Context, eng *engine.Engine, settings config.Settings, st *store.Store, id, want string) {
	t.Helper()
	p, err := st.Profile(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	for eng.Status().State != engine.StateConnected {
		if st := eng.Status(); st.State == engine.StateFailed || ctx.Err() != nil {
			t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if p, err = st.Profile(id); err == nil && listed(p) == want {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the ways:\n %s, want\n %s", listed(p), want)
		}
	}
}

// A way its server no longer gives stays, last, until one it gives now
// connects: the user is not left with ways that do not reach it.
func TestOldWaysStayUntilANewOneConnects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer origin.Close()
	s, st, id, first, second, after, both := movedServer(t, ctx)
	eng, settings := engineWith(t, ctx, st, origin.URL)
	for range 2 {
		connectKept(t, ctx, eng, settings, st, id, both)
		if err := eng.Disconnect(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := first.came.Load(); n < 2 {
		t.Errorf("%d connections at the old address", n)
	}
	moved, old := s.door(t, second), first.came.Load()
	connectKept(t, ctx, eng, settings, st, id, after)
	if moved.came.Load() == 0 || first.came.Load() != old {
		t.Errorf("connected at the old address %d times, at the new %d", first.came.Load()-old, moved.came.Load())
	}
}

// The connection that took up the server's ways goes on over them once its
// own is gone, with nothing asked of the user.
func TestTheConnectionGoesOnOverTheWaysGiven(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer origin.Close()
	s, st, id, first, second, after, both := movedServer(t, ctx)
	eng, settings := engineWith(t, ctx, st, origin.URL)
	connectKept(t, ctx, eng, settings, st, id, both)
	time.Sleep(200 * time.Millisecond) // the session has them too
	moved := s.door(t, second)
	first.close()
	began := time.Now()
	for moved.came.Load() == 0 || eng.Status().State != engine.StateConnected {
		if ctx.Err() != nil {
			t.Fatalf("still %s, %d came to the new address", eng.Status().StateName, moved.came.Load())
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("at the new address after %v", time.Since(began).Round(100*time.Millisecond))
	// The session moves there while it counts as connected, and what is asked for
	// before it has is not answered.
	for {
		body, err := askThroughSOCKS5(ctx, eng.Status().SOCKS5, origin.URL)
		if err == nil && string(body) == "ok" {
			break
		}
		if ctx.Err() != nil || time.Since(began) > 30*time.Second {
			t.Fatalf("through the tunnel after: %q, %v", body, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		p, err := st.Profile(id)
		if err == nil && listed(p) == after {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the ways:\n %s, want\n %s", listed(p), after)
		}
	}
}
