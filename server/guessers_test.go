// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iprodev/novracore/internal/config"
)

// guarded is a server with an SSH way and a QUIC one, whose clock and whose clients' addresses
// are the test's to say.
type guarded struct {
	*testServer
	ssh   string
	ahead atomic.Int64 // how far its clock is ahead

	mu    sync.Mutex
	lines []string // of its log, those of the SSH way
}

// startGuarded runs one. A connection from 127.0.113.N is taken for one from 203.0.113.N, and one
// from 127.0.0.1, where the tests' clients are, for one from here.
func startGuarded(t *testing.T, here string) *guarded {
	t.Helper()
	was, waited := seenAs, beforeNo
	t.Cleanup(func() { seenAs, beforeNo = was, waited })
	beforeNo = 10 * time.Millisecond
	seenAs = func(a netip.Addr) netip.Addr {
		if a == netip.MustParseAddr("127.0.0.1") {
			return netip.MustParseAddr(here)
		}
		if b := a.As16(); a.Is4() && b[12] == 127 && b[14] == 113 {
			return netip.AddrFrom4([4]byte{203, 0, 113, b[15]})
		}
		return a
	}
	g := &guarded{ssh: fmt.Sprintf("127.0.0.1:%d", freePort(t, false))}
	quic := fmt.Sprintf("127.0.0.1:%d", freePort(t, true))
	alice, _ := NewUser("alice")
	f := &File{
		Exit: Exit{AllowPrivate: true},
		Inbounds: []Inbound{
			{Type: InboundSSH, Listen: g.ssh, Address: g.ssh, User: "ops", Secret: "a-long-enough-secret"},
			{Type: InboundQUIC, Listen: quic, Address: quic, Name: "novra.test"},
		},
		Users: []User{alice},
		API:   &API{Listen: fmt.Sprintf("127.0.0.1:%d", freePort(t, false)), Token: NewToken()},
		State: "state.json",
	}
	dir := t.TempDir()
	priv, _, _ := GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(FormatKey(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	g.testServer = runServerWith(t, path, slog.New(slog.NewTextHandler(g, &slog.HandlerOptions{Level: slog.LevelDebug})), func(s *Server) {
		s.now = func() time.Time { return time.Now().Add(time.Duration(g.ahead.Load())) }
		s.book.clients.now = s.now
	})
	return g
}

// Write keeps the lines of the SSH way's log.
func (g *guarded) Write(b []byte) (int, error) {
	if strings.Contains(string(b), "component=ssh") {
		g.mu.Lock()
		g.lines = append(g.lines, strings.TrimSpace(string(b)))
		g.mu.Unlock()
	}
	return len(b), nil
}

func (g *guarded) log() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.lines...)
}

func (g *guarded) later(d time.Duration) { g.ahead.Add(int64(d)) }

// blocking is what the API says of the SSH way.
func (g *guarded) blocking(t *testing.T) WayBlocking {
	t.Helper()
	var ways []WayView
	if _, err := g.call("GET", "/api/inbounds", nil, &ways); err != nil || ways[0].Blocking == nil {
		t.Fatalf("the ways: %+v, %v", ways, err)
	}
	return *ways[0].Blocking
}

// waitForClient waits until a client is connected from an address, or none is any more.
func (g *guarded) waitForClient(t *testing.T, at string, there bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		c := &g.book.clients
		c.mu.Lock()
		p := c.by[netip.MustParsePrefix(at+"/32")]
		is := p != nil && p.open > 0
		c.mu.Unlock()
		if is == there {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a client is there: %v", is)
		}
	}
}

func dialFrom(t *testing.T, from, to string) net.Conn {
	t.Helper()
	c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 10 * time.Second}).Dial("tcp", to)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

// greets reports whether the way says what it is to a connection from there; one it is closed to
// is told nothing at all.
func (g *guarded) greets(t *testing.T, from string) bool {
	t.Helper()
	c := dialFrom(t, from, g.ssh)
	defer c.Close()
	line, err := bufio.NewReader(c).ReadString('\n')
	if err == nil && strings.HasPrefix(line, "SSH-2.0-OpenSSH_9.6p1") {
		return true
	}
	if line != "" || err == nil {
		t.Errorf("the way said %q, %v", line, err)
	}
	return false
}

// signIn tries to sign in from an address; nil when it did.
func (g *guarded) signIn(t *testing.T, from, name string, how ...ssh.AuthMethod) error {
	t.Helper()
	c := dialFrom(t, from, g.ssh)
	defer c.Close()
	return signInOver(c, name, how...)
}

func signInOver(c net.Conn, name string, how ...ssh.AuthMethod) error {
	conn, _, _, err := ssh.NewClientConn(c, "novra.test", &ssh.ClientConfig{User: name, Auth: how, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err == nil {
		conn.Close()
	}
	return err
}

func (g *guarded) wrong(t *testing.T, from string, times int) {
	t.Helper()
	var wg sync.WaitGroup
	for range times {
		c := dialFrom(t, from, g.ssh)
		wg.Go(func() {
			defer c.Close()
			if err := signInOver(c, "ops", ssh.Password("guess")); err == nil {
				t.Error("a wrong password was taken")
			}
		})
	}
	wg.Wait()
}

func aKey(t *testing.T) ssh.AuthMethod {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.PublicKeys(s)
}

// Three wrong names, passwords or keys within an hour, on one connection or several, close the
// way to an address for an hour: a connection from there is closed before a word is said. What
// is open goes on, and other addresses are let in.
func TestTheWayIsClosedToAGuesser(t *testing.T) {
	g := startGuarded(t, "127.0.0.1")
	const one, two, three, four, other = "127.0.113.1", "127.0.113.2", "127.0.113.3", "127.0.113.4", "127.0.113.9"
	right := ssh.Password("a-long-enough-secret")

	// Two, and it is open still; one that is open already as the third comes stays open.
	g.wrong(t, one, 2)
	if !g.greets(t, one) {
		t.Fatal("closed after two")
	}
	before := dialFrom(t, one, g.ssh)
	defer before.Close()
	g.wrong(t, one, 1)
	if g.greets(t, one) {
		t.Error("open after three wrong passwords")
	}
	if err := signInOver(before, "ops", right); err != nil {
		t.Errorf("a connection from before was cut: %v", err)
	}
	if !g.greets(t, other) || g.signIn(t, other, "ops", right) != nil {
		t.Error("another address is not let in")
	}

	// A wrong name with the right password, a key, and a wrong password.
	if g.signIn(t, two, "root", right) == nil || g.signIn(t, two, "ops", aKey(t)) == nil {
		t.Error("a wrong name or a key was taken")
	}
	if !g.greets(t, two) {
		t.Error("closed after a name and a key")
	}
	g.wrong(t, two, 1)
	if g.greets(t, two) {
		t.Error("open after a wrong name, a key and a wrong password")
	}

	// Three on one connection.
	n := 0
	many := ssh.RetryableAuthMethod(ssh.PasswordCallback(func() (string, error) { n++; return fmt.Sprint("guess", n), nil }), 5)
	if g.signIn(t, three, "ops", many) == nil || n != 3 {
		t.Errorf("%d passwords on one connection", n)
	}
	if g.greets(t, three) {
		t.Error("open after three on one connection")
	}

	// Two and, an hour later, one: not three within an hour.
	g.wrong(t, four, 2)
	g.later(time.Hour - time.Minute)
	if g.greets(t, one) || g.greets(t, two) || g.greets(t, three) {
		t.Error("open before the hour is over")
	}
	g.later(time.Minute)
	for _, a := range []string{one, two, three} {
		if !g.greets(t, a) {
			t.Errorf("%s: closed still after an hour", a)
		}
	}
	g.wrong(t, four, 1)
	if !g.greets(t, four) {
		t.Error("closed after two and, an hour later, one")
	}
	// It begins anew: three more, not one, close it again.
	g.wrong(t, one, 2)
	if !g.greets(t, one) {
		t.Error("closed again after two")
	}
	g.wrong(t, one, 1)
	if g.greets(t, one) {
		t.Error("open after three again")
	}
}

// The way is never closed to an address a client is connected from by another way, or was in the
// last day, however much is guessed from there; and one it was closed to is open as soon as a
// client connects from it.
func TestTheWayIsOpenToAClientsAddress(t *testing.T) {
	const here = "203.0.113.77" // as the server sees the clients and the guessers alike
	g := startGuarded(t, here)
	link, err := g.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	overSSH, overQUIC := 0, len(p.Chains)-2 // the last begins with what is written for a network
	if a, b := p.Chains[overSSH].Session.Type, p.Chains[overQUIC].Session.Type; a != "ssh" || b != "quic" {
		t.Fatalf("the ways: %s, %s", a, b)
	}

	// Closed, and open once a client is there.
	g.wrong(t, "127.0.0.1", 3)
	if g.greets(t, "127.0.0.1") {
		t.Fatal("open after three wrong passwords")
	}
	quic, err := connect(t, link, overQUIC)
	if err != nil {
		t.Fatal(err)
	}
	defer quic.Close()
	g.waitForClient(t, here, true)
	if !g.greets(t, "127.0.0.1") {
		t.Error("closed to a client's address")
	}
	if b := g.blocking(t); b.Blocked != 0 || b.Refused != 1 {
		t.Errorf("said to be closed to it still: %+v", b)
	}

	// A hundred wrong passwords, and the client's SSH connects the first time.
	g.wrong(t, "127.0.0.1", 100)
	ch, err := connectWithin(t, link, overSSH, 10*time.Second)
	if err != nil {
		t.Fatalf("the client over SSH after a hundred wrong passwords from its address: %v", err)
	}
	ch.Close()

	// So it stays while it is connected, however long, and for a day after.
	g.later(72 * time.Hour)
	g.wrong(t, "127.0.0.1", 4)
	if !g.greets(t, "127.0.0.1") {
		t.Error("closed while a client is connected")
	}
	quic.Close()
	g.waitForClient(t, here, false)
	g.later(23 * time.Hour)
	g.wrong(t, "127.0.0.1", 4)
	if !g.greets(t, "127.0.0.1") {
		t.Error("closed 23 hours after a client left")
	}
	g.later(2 * time.Hour)
	g.wrong(t, "127.0.0.1", 3)
	if g.greets(t, "127.0.0.1") {
		t.Error("open 25 hours after a client left")
	}
}

// Connections that break off before a password are what a filter does to clients: however many,
// they close nothing, and each has its line in the log.
func TestABrokenConnectionIsNoGuess(t *testing.T) {
	g := startGuarded(t, "127.0.0.1")
	const from = "127.0.113.5"
	var wg sync.WaitGroup
	for i := range 100 {
		c := dialFrom(t, from, g.ssh)
		wg.Go(func() {
			defer c.Close()
			switch i % 4 {
			case 0: // nothing at all
			case 1:
				fmt.Fprint(c, "SSH-2.0-Go\r\n")
				bufio.NewReader(c).ReadString('\n')
			case 2:
				fmt.Fprint(c, "SSH-2.0-Go\r\n")
				c.(*net.TCPConn).SetLinger(0) // reset
			case 3: // the keys are agreed on, and no password is given
				if err := signInOver(c, "ops"); err == nil {
					t.Error("signed in with nothing")
				}
			}
		})
	}
	wg.Wait()
	if !g.greets(t, from) {
		t.Error("closed after connections that broke off")
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		n := 0
		for _, l := range g.log() {
			if strings.Contains(l, "not signed in") && strings.Contains(l, from) {
				n++
			}
		}
		if n == 101 { // the greeting asked for above is one more
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d lines of a hundred", n)
		}
	}
	if b := g.blocking(t); b.Refused != 0 || b.Blocked != 0 {
		t.Errorf("turned away: %+v", b)
	}
}

// Forty addresses that try 35 times each, four at once, as they came to a server, had 1,400 lines
// in its log; now they have one each and one for the hour.
func TestTheLogOfGuessers(t *testing.T) {
	g := startGuarded(t, "127.0.0.1")
	var wg sync.WaitGroup
	for n := range 40 {
		from := fmt.Sprintf("127.0.113.%d", 10+n)
		wg.Go(func() {
			for i := 0; i < 35; i += 4 {
				var four sync.WaitGroup
				for range min(4, 35-i) {
					c := dialFrom(t, from, g.ssh)
					four.Go(func() { defer c.Close(); signInOver(c, "root", ssh.Password("guess")) })
				}
				four.Wait()
			}
		})
	}
	wg.Wait()
	g.later(time.Hour)
	g.tidyGuessers()
	lines := g.log()
	t.Logf("%d lines, such as\n%s\n%s", len(lines), lines[0], lines[len(lines)-1])
	if len(lines) >= 50 {
		t.Errorf("%d lines", len(lines))
	}
	closed := 0
	for _, l := range lines {
		if strings.Contains(l, "closed to an address that guesses") && strings.Contains(l, "from=203.0.113.") && strings.Contains(l, "wrong=3") && strings.Contains(l, "until=") {
			closed++
		}
	}
	// Three of an address's first four are let in at least, and the rest turned away: the fourth
	// may come as the third is told no.
	var wrong, addresses, away int
	_, last, _ := strings.Cut(lines[len(lines)-1], "guesses in the last hour")
	fmt.Sscanf(last, `" component=ssh wrong=%d addresses=%d "turned away"=%d`, &wrong, &addresses, &away)
	if closed != 40 || addresses != 40 || wrong < 120 || wrong > 160 || wrong+away != 1400 {
		t.Errorf("%d addresses closed; the hour's line: %s", closed, last)
	}
	if b := g.blocking(t); b.Refused != away {
		t.Errorf("%d turned away, by the log %d", b.Refused, away)
	}
	// Nothing in an hour, no line.
	g.later(time.Hour)
	g.tidyGuessers()
	if n := len(g.log()); n != len(lines) {
		t.Errorf("%d lines more for an hour with nothing", n-len(lines))
	}
}

// What the API says of it, and how it is set: numbers and no address, over the last day.
func TestWhatTheAPISaysOfGuessers(t *testing.T) {
	g := startGuarded(t, "127.0.0.1")
	began := g.now()
	b := g.blocking(t)
	if !b.On || b.After != 3 || b.For != 3600 || b.Refused != 0 || b.Blocked != 0 || b.Since.After(began) || began.Sub(b.Since) > time.Minute {
		t.Fatalf("before anything: %+v", b)
	}
	since := b.Since
	for _, from := range []string{"127.0.113.21", "127.0.113.22"} {
		g.wrong(t, from, 3)
		for range 5 {
			if g.greets(t, from) {
				t.Fatal("open after three wrong passwords")
			}
		}
	}
	if b = g.blocking(t); b.Refused != 10 || b.Blocked != 2 || !b.Since.Equal(since) {
		t.Errorf("after ten connections turned away from two addresses: %+v", b)
	}
	var raw []map[string]json.RawMessage
	g.call("GET", "/api/inbounds", nil, &raw)
	if s := string(raw[0]["blocking"]); strings.Contains(s, "113") || !strings.Contains(s, `"refused":10,"blocked":2,"since":"`) {
		t.Errorf("as it is said: %s", s)
	}
	if raw[1]["blocking"] != nil {
		t.Errorf("of the QUIC way: %s", raw[1]["blocking"])
	}

	// Changed as it runs: what is open stays, and what is counted. A plain connection that waits
	// for its greeting's answer would be cut by a way that starts again.
	held := dialFrom(t, "127.0.113.30", g.ssh)
	defer held.Close()
	r := bufio.NewReader(held)
	r.ReadString('\n')
	set := func(change map[string]any, want int) (v WayView) {
		t.Helper()
		if code, err := g.call("PATCH", "/api/inbounds/1", change, &v); code != want {
			t.Errorf("%v: %d %v", change, code, err)
		}
		return v
	}
	if v := set(map[string]any{"block_after": 5, "block_for": 60}, http.StatusOK); v.Blocking.After != 5 || v.Blocking.For != 60 || v.Blocking.Refused != 10 || !v.Blocking.Since.Equal(since) {
		t.Errorf("five, for a minute: %+v", v.Blocking)
	}
	if f, err := ReadFile(g.path); err != nil || f.Inbounds[0].BlockAfter != 5 || f.Inbounds[0].BlockFor != 60 {
		t.Errorf("the file: %+v %v", f.Inbounds[0], err)
	}
	g.wrong(t, "127.0.113.31", 4)
	if !g.greets(t, "127.0.113.31") {
		t.Error("closed after four")
	}
	g.wrong(t, "127.0.113.31", 1)
	if g.greets(t, "127.0.113.31") {
		t.Error("open after five")
	}
	g.later(time.Minute)
	if !g.greets(t, "127.0.113.31") {
		t.Error("closed after its minute")
	}
	// Never: those it was closed to are let in, and it says so.
	if v := set(map[string]any{"block_after": -1}, http.StatusOK); v.Blocking.On || v.Blocking.Blocked != 0 {
		t.Errorf("never: %+v", v.Blocking)
	}
	g.wrong(t, "127.0.113.32", 10)
	if !g.greets(t, "127.0.113.32") || !g.greets(t, "127.0.113.21") {
		t.Error("closed though it is off")
	}
	// The usual again.
	if v := set(map[string]any{"block_after": 0, "block_for": 0}, http.StatusOK); !v.Blocking.On || v.Blocking.After != 3 || v.Blocking.For != 3600 {
		t.Errorf("the usual: %+v", v.Blocking)
	}
	held.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := r.ReadByte(); err == nil || err == io.EOF || !strings.Contains(err.Error(), "timeout") {
		// The key exchange's first message may be there, which is as good.
		if err != nil {
			t.Errorf("a connection was cut as the way was changed: %v", err)
		}
	}
	for _, bad := range []map[string]any{{"block_after": -2}, {"block_after": 101}, {"block_for": -1}, {"block_for": 31 * 24 * 3600}} {
		set(bad, http.StatusBadRequest)
	}
	if code, _ := g.call("PATCH", "/api/inbounds/2", map[string]any{"block_after": 3}, nil); code != http.StatusBadRequest {
		t.Errorf("on a QUIC way: %d", code)
	}

	// A day later nothing of it is counted, and it is said from when it is.
	g.later(24 * time.Hour)
	b = g.blocking(t)
	if from := g.now().Add(-24 * time.Hour); b.Refused != 0 || b.Blocked != 0 || from.Sub(b.Since).Abs() > 2*time.Second {
		t.Errorf("a day later: %+v", b)
	}
}

func aGuesser(clock *time.Time, own ...string) *guessers {
	now := func() time.Time { return *clock }
	return newGuessers(now, &clientPlaces{now: now}, func(p netip.Prefix) bool {
		for _, a := range own {
			if p.Contains(netip.MustParseAddr(a)) {
				return true
			}
		}
		return false
	}, slog.New(slog.DiscardHandler))
}

func tcpAt(a netip.Addr) net.Addr { return net.TCPAddrFromAddrPort(netip.AddrPortFrom(a, 40000)) }

// The way is never closed to the machine itself, nor to a network that is not the internet: a
// relay or a tunnel may stand before it. Of IPv6 a whole /64 is one.
func TestWhoIsSpared(t *testing.T) {
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	g := aGuesser(&clock, "203.0.113.7", "2001:db8:7::1")
	closed := func(a string) bool {
		at := tcpAt(netip.MustParseAddr(a))
		for range 3 {
			g.guessed(at)
		}
		return g.turnsAway(at)
	}
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.1", "100.64.3.4", "169.254.1.1", "::1", "fd00::1", "fe80::1", "203.0.113.7", "::ffff:203.0.113.7", "2001:db8:7::1"} {
		if closed(a) {
			t.Errorf("closed to %s", a)
		}
	}
	for _, a := range []string{"203.0.113.8", "::ffff:203.0.113.9", "2001:db8:8::1"} {
		if !closed(a) {
			t.Errorf("open to %s", a)
		}
	}
	if !g.turnsAway(tcpAt(netip.MustParseAddr("2001:db8:8::ffff:2"))) || g.turnsAway(tcpAt(netip.MustParseAddr("2001:db8:8:1::1"))) {
		t.Error("a /64 is not one address")
	}
	if g.turnsAway(nil) || g.turnsAway(&net.UnixAddr{Name: "x"}) {
		t.Error("closed to who is not known")
	}
	if n := len(g.by); n != 3 {
		t.Errorf("%d addresses kept", n)
	}
	if a, b := placeName(netip.MustParseAddr("::ffff:203.0.113.9")), placeName(netip.MustParseAddr("2001:db8:8::1")); a != "203.0.113.9" || b != "2001:db8:8::1/64" {
		t.Errorf("in the log: %s, %s", a, b)
	}
	// Old ones are forgotten.
	clock = clock.Add(2 * time.Hour)
	g.tidy()
	if len(g.by) != 0 || g.order.Len() != 0 {
		t.Errorf("%d addresses kept with nothing to know of them", len(g.by))
	}
}

// However many addresses guess, 65,536 are kept at most; the one there was nothing from the
// longest goes first. So of clients' addresses.
func TestGuessersAreBounded(t *testing.T) {
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	g := aGuesser(&clock)
	at := func(i int) netip.Addr {
		return netip.AddrFrom4([4]byte{byte(20 + i>>24), byte(i >> 16), byte(i >> 8), byte(i)})
	}
	persistent := tcpAt(netip.MustParseAddr("203.0.113.1"))
	for range 3 {
		g.guessed(persistent)
	}
	const many = 1_000_000
	for i := range many {
		if i%1000 == 0 {
			clock = clock.Add(time.Millisecond)
			if !g.turnsAway(persistent) {
				t.Fatalf("one that goes on was forgotten after %d others", i)
			}
		}
		g.guessed(tcpAt(at(i)))
		if len(g.by) > mostPlaces {
			t.Fatalf("%d addresses after %d", len(g.by), i+1)
		}
	}
	if len(g.by) != mostPlaces || g.order.Len() != mostPlaces || len(g.hour.places) > mostPlaces {
		t.Errorf("%d addresses, %d in order, %d in the hour", len(g.by), g.order.Len(), len(g.hour.places))
	}
	if g.by[placeOf(at(many-1))] == nil || g.by[placeOf(at(0))] != nil {
		t.Error("not the oldest went")
	}

	c := &clientPlaces{now: func() time.Time { return clock }}
	stays := c.came("203.0.113.1:9")
	for i := range 2 * mostPlaces {
		c.came(netip.AddrPortFrom(at(i), 9).String())()
	}
	if len(c.by) > mostPlaces+1 || !c.has(placeOf(netip.MustParseAddr("203.0.113.1"))) || !c.has(placeOf(at(2*mostPlaces-1))) || c.has(placeOf(at(0))) {
		t.Errorf("%d clients' addresses", len(c.by))
	}
	stays()
	clock = clock.Add(clientFor)
	c.came("203.0.113.2:9")()
	if len(c.by) != 1 {
		t.Errorf("%d clients' addresses after a day", len(c.by))
	}
	// One that has none, as a client behind resolvers, is no address.
	c.came("")()
	if len(c.by) != 1 {
		t.Error("an address that is none was kept")
	}
}
