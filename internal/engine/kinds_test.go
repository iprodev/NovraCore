// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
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
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/server"
)

// lineWay passes TCP connections on to a target as a line would: each for
// fade after it began, if fade is set, then dropping what it carries
// without a word, as a network that stops a kind of way; all of them held
// up while the line stalls (what they carry waits, and comes when it ends);
// all dropping everything, the new ones too, once it is off.
type lineWay struct {
	ln     net.Listener
	target string
	fade   time.Duration
	made   atomic.Int64
	off    atomic.Bool
	drip   atomic.Pointer[time.Time] // the connections made before it carry 100 bytes a second
	most   atomic.Int64              // each connection carries so many bytes, and then nothing; 0: all
	mute   atomic.Pointer[time.Time] // the connections made before it carry nothing
	mu     sync.Mutex
	stall  chan struct{} // closed when the stall ends; nil while none
	closed []net.Conn
}

func newLineWay(t *testing.T, target string, fade time.Duration) *lineWay {
	t.Helper()
	return newLineWayAt(t, "127.0.0.1:0", target, fade)
}

func newLineWayAt(t *testing.T, at, target string, fade time.Duration) *lineWay {
	t.Helper()
	ln, err := (&net.ListenConfig{Control: smallPackets}).Listen(context.Background(), "tcp", at)
	if err != nil {
		t.Fatal(err)
	}
	w := &lineWay{ln: ln, target: target, fade: fade}
	t.Cleanup(func() {
		ln.Close()
		w.mu.Lock()
		for _, c := range w.closed {
			c.Close()
		}
		w.mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			w.made.Add(1)
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			w.mu.Lock()
			w.closed = append(w.closed, c, s)
			w.mu.Unlock()
			began, passed := time.Now(), &atomic.Int64{}
			go w.pass(c, s, began, passed)
			go w.pass(s, c, began, passed)
		}
	}()
	return w
}

func (w *lineWay) pass(from, to net.Conn, began time.Time, passed *atomic.Int64) {
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		if err != nil {
			to.Close()
			return
		}
		w.mu.Lock()
		stall := w.stall
		w.mu.Unlock()
		if stall != nil {
			<-stall
		}
		if before := w.mute.Load(); before != nil && began.Before(*before) || w.off.Load() || w.fade > 0 && time.Since(began) >= w.fade {
			continue
		}
		if most := w.most.Load(); most > 0 && passed.Add(int64(n)) > most {
			continue
		}
		for rest := buf[:n]; len(rest) > 0; {
			k := len(rest)
			if before := w.drip.Load(); before != nil && began.Before(*before) {
				k = min(k, 10)
				time.Sleep(100 * time.Millisecond)
			}
			if _, err := to.Write(rest[:k]); err != nil {
				from.Close()
				return
			}
			rest = rest[k:]
		}
	}
}

// dripNow has the connections made so far carry next to nothing, though
// they stay up and what they carry comes through in the end.
func (w *lineWay) dripNow() {
	now := time.Now()
	w.drip.Store(&now)
}

// muteNow has the connections made so far carry nothing any more, without a word: as where a
// device slept, and their far end or a NAT let them go meanwhile.
func (w *lineWay) muteNow() {
	now := time.Now()
	w.mute.Store(&now)
}

func (w *lineWay) addr() string { return w.ln.Addr().String() }

// stallFor holds everything up for d.
func stallFor(d time.Duration, ways ...*lineWay) {
	end := make(chan struct{})
	for _, w := range ways {
		w.mu.Lock()
		w.stall = end
		w.mu.Unlock()
	}
	time.AfterFunc(d, func() {
		for _, w := range ways {
			w.mu.Lock()
			w.stall = nil
			w.mu.Unlock()
		}
		close(end)
	})
}

// kindsBench is a server with a TLS, an XHTTP and an SSH way, and, asked
// for, a way over DNS; each way but DNS reached through a lineWay of its
// own, all at 127.0.0.1; and an engine connected to it.
type kindsBench struct {
	e           *Engine
	p           config.Profile
	tls, x, ssh *lineWay
	echo        string
	socks       atomic.Pointer[string]
	settings    config.Settings
	options     ConnectOptions
	// asking are the asks made beside the test (askBeside), waited for
	// once it ends.
	asking        sync.WaitGroup
	ctx           context.Context
	tlsAt, xAt    int // the chains' places in the profile
	sshAt, dnsAt  int
	tlsStages, xS string
}

func newKindsBench(t *testing.T, ctx context.Context, tlsFade time.Duration, withDNS bool) *kindsBench {
	t.Helper()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort, xPort, sshPort, dnsPort := freePort(t), freePort(t), freePort(t), freePort(t)
	hemn, _ := server.NewUser("hemn")
	inbounds := []server.Inbound{
		{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test", Forms: []string{config.FormWhole}},
		{Type: server.InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", xPort), Address: fmt.Sprintf("127.0.0.1:%d", xPort), Name: "x.novra.test", Path: "/k3v9q2m7x1", Forms: []string{config.FormWhole}},
		{Type: server.InboundSSH, Listen: fmt.Sprintf("127.0.0.1:%d", sshPort), Address: "127.0.0.1", User: "ops", Secret: "a-long-enough-secret"},
	}
	if withDNS {
		inbounds = append(inbounds, server.Inbound{Type: server.InboundDNS, Listen: fmt.Sprintf("127.0.0.1:%d", dnsPort), Zone: "t.novra.test", Resolvers: []string{fmt.Sprintf("127.0.0.1:%d", dnsPort)}})
	}
	f := &server.File{Exit: server.Exit{AllowPrivate: true}, Inbounds: inbounds, Users: []server.User{hemn}, State: "state.json"}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	srv, err := server.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Run(sctx) }()
	t.Cleanup(func() { stop(); <-done })
	serving(t, srv)
	link, err := srv.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	b := &kindsBench{ctx: ctx, tlsAt: -1, xAt: -1, sshAt: -1, dnsAt: -1}
	t.Cleanup(b.asking.Wait)
	b.tls = newLineWay(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), tlsFade)
	b.x = newLineWay(t, fmt.Sprintf("127.0.0.1:%d", xPort), 0)
	b.ssh = newLineWay(t, fmt.Sprintf("127.0.0.1:%d", sshPort), 0)
	for i, c := range p.Chains {
		switch {
		case c.OverDNS():
			b.dnsAt = i
		case c.Session.Type == "tls":
			b.tlsAt, p.Chains[i] = i, through(t, c, b.tls.addr())
		case c.Session.Type == "xhttp":
			b.xAt, p.Chains[i] = i, through(t, c, b.x.addr())
		case c.Session.Type == "ssh":
			b.sshAt, p.Chains[i] = i, through(t, c, b.ssh.addr())
		}
	}
	if b.tlsAt < 0 || b.xAt < 0 || b.sshAt < 0 || withDNS && b.dnsAt < 0 {
		t.Fatalf("the link's ways: %v", p.Chains)
	}
	b.p = p
	b.tlsStages, b.xS = p.Chains[b.tlsAt].Stages(), p.Chains[b.xAt].Stages()
	b.echo = echoServer(t)
	b.e = New(Config{Registry: builtin.Registry(), Logger: testLog(t), Network: func() string { return "test" }})
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { b.e.Run(ectx); close(stopped) }()
	t.Cleanup(func() { stopEngine(); <-stopped })
	b.settings = config.DefaultSettings()
	b.settings.SOCKS5.Listen = "127.0.0.1:0"
	b.settings.Health.Targets = []string{b.echo}
	b.settings.Discovery.Enabled = false
	b.settings.DNSTunnel = config.DNSTunnelSettings{Resolvers: []string{fmt.Sprintf("127.0.0.1:%d", dnsPort)}}
	b.connect(t)
	return b
}

// through is way c with its server reached at addr.
func through(t *testing.T, c config.Chain, addr string) config.Chain {
	t.Helper()
	var opts map[string]any
	if err := json.Unmarshal(c.Session.Options, &opts); err != nil {
		t.Fatal(err)
	}
	opts["server"] = addr
	stage := *c.Session
	stage.Options, _ = json.Marshal(opts)
	c.Session = &stage
	return c
}

// connect connects the engine, and waits until it is.
func (b *kindsBench) connect(t *testing.T) {
	t.Helper()
	if err := b.e.Connect(b.ctx, b.p, b.settings, b.options); err != nil {
		t.Fatal(err)
	}
	for st := b.e.Status(); st.State != StateConnected; st = b.e.Status() {
		if st.State == StateFailed || b.ctx.Err() != nil {
			t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
	socks := b.e.Status().SOCKS5
	b.socks.Store(&socks)
}

// askBeside asks for d beside what the test does, as an application keeps
// asking.
func (b *kindsBench) askBeside(d time.Duration) {
	b.asking.Add(1)
	go func() {
		defer b.asking.Done()
		b.askFor(d)
	}()
}

// made is how many connections were made to the server's ways, but over
// DNS.
func (b *kindsBench) made() int64 { return b.tls.made.Load() + b.x.made.Load() + b.ssh.made.Load() }

// ask makes a connection through the tunnel, as an application does, and
// says whether its few bytes came back within 5 s.
func (b *kindsBench) ask() bool {
	conn, err := net.DialTimeout("tcp", *b.socks.Load(), time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	dst, _ := transport.ParseAddress(b.echo)
	if socks5.Connect(conn, dst) != nil {
		return false
	}
	msg := make([]byte, 200)
	if _, err := conn.Write(msg); err != nil {
		return false
	}
	_, err = io.ReadFull(conn, msg)
	return err == nil
}

// askFor asks every 300 ms for d, and returns how many were answered of
// how many.
func (b *kindsBench) askFor(d time.Duration) (answered, asked int) {
	return b.askEvery(300*time.Millisecond, d)
}

// askEvery asks once in every for d, and returns how many were answered of
// how many.
func (b *kindsBench) askEvery(every, d time.Duration) (answered, asked int) {
	var n, ok atomic.Int64
	var wg sync.WaitGroup
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(every) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.Add(1)
			if b.ask() {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	return int(ok.Load()), int(n.Load())
}

func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

// testLog is the engine's log: to standard error where NOVRA_TEST_LOG is
// set, else nowhere.
func testLog(t *testing.T) *slog.Logger {
	t.Helper()
	if os.Getenv("NOVRA_TEST_LOG") == "" {
		return nil
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// serving waits until the server's ways in are served: what it does beside, as it starts, reading
// lists above all, takes a busy machine now less than 100 ms and now more.
func serving(t *testing.T, s *server.Server) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		ways := s.Ways()
		if !slices.ContainsFunc(ways, func(w server.WayView) bool { return w.State != "serving" && w.State != "off" }) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server's ways: %+v", ways)
		}
	}
}

// waitFor waits for cond, or fails saying what.
func waitFor(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(within); !cond(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not in %v", what, within)
		}
	}
}

// On an address, TLS is stopped a second and a half after each of its
// ways is made while the others hold there. The TLS way connected first,
// alone: silent, it is made again beside itself, and the session goes on; and
// stopped again, the session moves to another kind within seconds. TLS is
// counted stopped, not the address, which does not rest; no connection is
// made to TLS once the session left it; and connecting again takes the kind
// that held, not the way over DNS, nor TLS.
func TestAKindThatDoesNotHold(t *testing.T) {
	saved := heldAfter
	heldAfter = 3 * time.Second
	t.Cleanup(func() { heldAfter = saved })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	b := newKindsBench(t, ctx, 1500*time.Millisecond, true)
	start := time.Now()
	if st := b.e.Status(); st.Chain != b.tlsStages {
		t.Fatalf("connected over %s, not TLS first", st.Chain)
	}
	b.askBeside(20 * time.Second)
	waitFor(t, 20*time.Second, "the session moved", func() bool { return b.e.Status().Chain != b.tlsStages })
	moved, to := time.Since(start), b.e.Status().Chain
	t.Logf("moved %v after connecting to %s; %d connections to TLS", moved.Round(100*time.Millisecond), to, b.tls.made.Load())
	if moved > 15*time.Second {
		t.Errorf("the session moved %v after TLS was stopped", moved)
	}
	at := slices.IndexFunc(b.p.Chains, func(c config.Chain) bool { return c.Stages() == to })
	if at < 0 || b.p.Chains[at].OverDNS() {
		t.Fatalf("moved to %s", to)
	}
	tlsMade := b.tls.made.Load()
	answered, asked := b.askFor(10 * time.Second)
	if answered < asked*9/10 {
		t.Errorf("%d of %d asked were answered after the move", answered, asked)
	}
	// The last of them short ones, ready while another kind was looked for (goshort.go).
	if n := b.tls.made.Load(); n > 9 || n != tlsMade {
		t.Errorf("%d connections to TLS, %d of them after the session left it", n, n-tlsMade)
	}
	now := time.Now()
	tlsChain := b.p.Chains[b.tlsAt]
	if b.e.steady.addrRests("test", tlsChain, now) {
		t.Error("the address rests, another kind holding there")
	}
	if !b.e.steady.youngHere("test", tlsChain) {
		t.Error("TLS is not counted stopped")
	}
	if !b.e.steady.kindHeld("test", b.p.Chains[at], now) {
		t.Errorf("%s is not counted as holding", to)
	}

	// Connecting again: a kind that held, not DNS, nor TLS.
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	b.connect(t)
	if st := b.e.Status(); st.Chain == b.tlsStages || strings.Contains(st.Chain, "dns") {
		t.Errorf("connected again over %s, not %s or another that held", st.Chain, to)
	}
	if n := b.tls.made.Load(); n != tlsMade {
		t.Errorf("connecting again made %d connections to TLS", n-tlsMade)
	}
}

// Every way silent together for ten seconds, as a line that stalls: the
// way made beside them does not answer either, nothing is counted, no
// other connection is made, and the session stays on its way.
func TestTheLineStalls(t *testing.T) {
	savedHeld, savedReady := heldAfter, readyAfter
	heldAfter, readyAfter = time.Second, [2]time.Duration{time.Second, time.Second}
	t.Cleanup(func() { heldAfter, readyAfter = savedHeld, savedReady })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	b := newKindsBench(t, ctx, 0, false)
	waitFor(t, 15*time.Second, "a way kept ready", func() bool { return len(b.e.Status().Extra) == 1 })
	// The chosen way's second connection opens; then nothing more.
	waitFor(t, 20*time.Second, "the chosen way's second connection", func() bool { return b.tls.made.Load() >= 2 })
	for last := b.made(); ; last = b.made() {
		time.Sleep(3 * time.Second)
		if b.made() == last {
			break
		}
	}
	chosen, before := b.e.Status().Chain, b.made()
	b.askBeside(16 * time.Second)
	stallFor(10*time.Second, b.tls, b.x, b.ssh)
	time.Sleep(16 * time.Second)
	if answered, asked := b.askFor(5 * time.Second); answered < asked*9/10 {
		t.Errorf("%d of %d asked were answered after the stall", answered, asked)
	}
	st := b.e.Status()
	if st.Chain != chosen || st.State != StateConnected {
		t.Errorf("the session is %s over %s, not over %s", st.StateName, st.Chain, chosen)
	}
	if made := b.made() - before; made > 6 {
		t.Errorf("%d connections were made in the 10 s the line stalled (TLS %d, XHTTP %d, SSH %d in all); one at a time, beside the silent ways, each given some seconds",
			made, b.tls.made.Load(), b.x.made.Load(), b.ssh.made.Load())
	}
	now := time.Now()
	for _, i := range []int{b.tlsAt, b.xAt, b.sshAt} {
		if c := b.p.Chains[i]; b.e.steady.youngHere("test", c) || b.e.steady.kindRests("test", c, now) {
			t.Errorf("%s counted stopped by a stalling line", c.Stages())
		}
	}
	if st.Steadiness != "" || b.e.steady.unsteady("test", now) {
		t.Errorf("the network said not to hold: %q, unsteady %v", st.Steadiness, b.e.steady.unsteady("test", now))
	}
}

// Every way goes off for twenty seconds, what it carried lost, and comes back:
// nothing is given up on, however often it was tried, and what is asked is
// answered within some seconds of it.
func TestAllWaysGoOff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	b := newKindsBench(t, ctx, 0, false)
	time.Sleep(5 * time.Second)
	before := b.made()
	ways := []*lineWay{b.tls, b.x, b.ssh}
	for _, w := range ways {
		w.off.Store(true)
	}
	b.askBeside(40 * time.Second)
	waitFor(t, 6*time.Second, "said to be stalled", func() bool { st := b.e.Status(); return st.Stalled || st.State != StateConnected })
	time.Sleep(15 * time.Second)
	t.Logf("%d connections in the 20 s every way was off; the engine is %s", b.made()-before, b.e.Status().StateName)
	for _, w := range ways {
		w.off.Store(false)
	}
	back := time.Now()
	waitFor(t, 20*time.Second, "answered again", b.ask)
	t.Logf("answered again %v after the ways came back", time.Since(back).Round(100*time.Millisecond))
	waitFor(t, 5*time.Second, "said to carry again", func() bool { st := b.e.Status(); return !st.Stalled && st.State == StateConnected })
}
