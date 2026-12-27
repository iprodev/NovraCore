// SPDX-License-Identifier: AGPL-3.0-or-later

package torrents

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

type whoKey struct{}

// as is a stream of a user's, on a device.
func as(user, device string) context.Context {
	return context.WithValue(context.Background(), whoKey{}, [2]string{user, device})
}

func who(ctx context.Context) (string, string) {
	v, _ := ctx.Value(whoKey{}).([2]string)
	return v[0], v[1]
}

func to(t testing.TB, s string) transport.Address {
	t.Helper()
	a, err := transport.ParseAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func hello(t testing.TB, name string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go tls.Client(client, &tls.Config{ServerName: name}).Handshake()
	buf := make([]byte, 4096)
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

const (
	peerHandshake = "\x13BitTorrent protocol\x00\x00\x00\x00\x00\x10\x00\x05"
	dhtPing       = "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"
	udpTracker    = "\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00abcd"
)

var utpOpens = string(append([]byte{0x41}, make([]byte, 19)...))

// everywhere are rules that block BitTorrent, wherever to.
func everywhere(context.Context, string, transport.Address, string) bool { return true }

// show gives a guard pieces, and returns how many it wanted and what it said.
func show(g *Rules, ctx context.Context, network string, dst transport.Address, pieces ...[]byte) (int, error) {
	look := g.First(ctx, network, dst)
	for i, p := range pieces {
		p = bytes.Clone(p)
		more, err := look(p)
		clear(p) // the caller uses its buffer again
		if err != nil || !more {
			return i + 1, err
		}
	}
	return len(pieces), nil
}

func TestWhatIsRefused(t *testing.T) {
	tracker := func(name string) bool { return name == "tracker.test" }
	dst := to(t, "203.0.113.7:6881")
	announce := []byte("GET /announce?info_hash=%ca%67 HTTP/1.1\r\nHost: x.test\r\n\r\n")
	named, other := hello(t, "tracker.test"), hello(t, "www.example.test")
	for name, c := range map[string]struct {
		network string
		pieces  [][]byte
		refused bool
		seen    int
	}{
		"a peer":                 {"tcp", [][]byte{[]byte(peerHandshake)}, true, 1},
		"a peer, a byte a time":  {"tcp", bytes.SplitAfter([]byte(peerHandshake[:20]), nil), true, 20},
		"announce":               {"tcp", [][]byte{announce}, true, 1},
		"announce, in two":       {"tcp", [][]byte{announce[:9], announce[9:]}, true, 2},
		"a tracker over TLS":     {"tcp", [][]byte{named}, true, 1},
		"the same, in three":     {"tcp", [][]byte{named[:3], named[3:80], named[80:]}, true, 3},
		"a site over TLS":        {"tcp", [][]byte{other, other}, false, 1},
		"a site, in two":         {"tcp", [][]byte{other[:80], other[80:], other}, false, 2},
		"a page":                 {"tcp", [][]byte{[]byte("GET / HTTP/1.1\r\nHost: tracker.test\r\n\r\n"), announce}, false, 1},
		"mail":                   {"tcp", [][]byte{[]byte("EHLO x.test\r\n"), []byte(peerHandshake)}, false, 1},
		"like nothing":           {"tcp", [][]byte{bytes.Repeat([]byte{0xa7}, 200), []byte(peerHandshake)}, false, 1},
		"the DHT":                {"udp", [][]byte{[]byte(dhtPing)}, true, 1},
		"uTP":                    {"udp", [][]byte{[]byte(utpOpens)}, true, 1},
		"a tracker over UDP":     {"udp", [][]byte{[]byte(udpTracker)}, true, 1},
		"uTP, not at once":       {"udp", [][]byte{{1}, {2}, []byte(utpOpens)}, true, 3},
		"a call":                 {"udp", [][]byte{{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, {0x80, 0x6f}, {0x80, 0x6f}, {0x80, 0x6f}, []byte(utpOpens)}, false, 4},
		"a TCP peer's, over UDP": {"udp", [][]byte{[]byte(peerHandshake)}, false, 1},
	} {
		g := New(who, tracker, nil).By(everywhere)
		seen, err := show(g, as("u", "d"), c.network, dst, c.pieces...)
		if errors.Is(err, ErrRefused) != c.refused || seen != c.seen {
			t.Errorf("%s: %v after %d, want refused %v after %d", name, err, seen, c.refused, c.seen)
		}
	}
}

// The rules decide: they are asked of what is BitTorrent, and only of that, by where it goes
// to; and what they let through is not looked at further, nor kept.
func TestTheRulesDecide(t *testing.T) {
	var asked []string
	open := to(t, "203.0.113.9:6881")
	tracker := func(name string) bool { return strings.HasPrefix(name, "tracker") }
	g := New(who, tracker, nil).By(func(_ context.Context, network string, dst transport.Address, name string) bool {
		asked = append(asked, strings.TrimSpace(network+" "+dst.String()+" "+name))
		return dst != open && name != "tracker.open.test" && dst.Host() != "tracker.open.test"
	})
	ctx, blocked := as("u", "d"), to(t, "203.0.113.7:6881")
	announce := []byte("GET /announce?info_hash=%ca%67 HTTP/1.1\r\nHost: tracker.open.test\r\n\r\n")
	for _, c := range []struct {
		what, network string
		dst           transport.Address
		said          []byte
		refused       bool
		asked         string
	}{
		{"a peer", "tcp", blocked, []byte(peerHandshake), true, "tcp 203.0.113.7:6881"},
		{"a peer they let through", "tcp", open, []byte(peerHandshake), false, "tcp 203.0.113.9:6881"},
		{"the same over UDP", "udp", open, []byte(utpOpens), false, "udp 203.0.113.9:6881"},
		{"a tracker they let through, over HTTP", "tcp", blocked, announce, false, "tcp 203.0.113.7:6881 tracker.open.test"},
		{"the same over HTTPS", "tcp", to(t, "203.0.113.8:443"), hello(t, "tracker.open.test"), false, "tcp 203.0.113.8:443 tracker.open.test"},
		{"another", "tcp", to(t, "203.0.113.8:443"), hello(t, "tracker.test"), true, "tcp 203.0.113.8:443 tracker.test"},
		{"a site", "tcp", to(t, "203.0.113.8:443"), hello(t, "www.example.test"), false, ""},
	} {
		asked = nil
		if _, err := show(g, ctx, c.network, c.dst, c.said); errors.Is(err, ErrRefused) != c.refused {
			t.Errorf("%s: %v", c.what, err)
		}
		if got := strings.Join(asked, ", "); got != c.asked {
			t.Errorf("%s: the rules were asked of %q, want %q", c.what, got, c.asked)
		}
	}
	for dst, refused := range map[string]bool{"203.0.113.7:6881": true, "203.0.113.9:6881": false, "tracker.test:443": true, "tracker.open.test:443": false} {
		if err := g.Reach(ctx, "tcp", to(t, dst)); errors.Is(err, ErrRefused) != refused {
			t.Errorf("%s, once more: %v", dst, err)
		}
	}
	// Other rules go by the same peers: these let the first through.
	if err := g.Guard.By(func(context.Context, string, transport.Address, string) bool { return false }).Reach(ctx, "tcp", blocked); err != nil {
		t.Errorf("a peer that other rules let through: %v", err)
	}
	if err := g.Guard.By(everywhere).Reach(ctx, "tcp", blocked); !errors.Is(err, ErrRefused) {
		t.Errorf("a peer, by rules made anew: %v", err)
	}
}

// An address BitTorrent was spoken to is not reached again for the same device, over
// TCP or UDP, until a while after the last time; another port of it is, and it is for
// other devices and users.
func TestAPeerIsNotReachedAgain(t *testing.T) {
	now := time.Now()
	g := New(who, nil, nil).By(everywhere)
	g.now = func() time.Time { return now }
	mine, dst := as("u", "phone"), to(t, "203.0.113.7:51413")
	if err := g.Reach(mine, "udp", dst); err != nil {
		t.Fatalf("before anything was said: %v", err)
	}
	if _, err := show(g, mine, "udp", dst, []byte(utpOpens)); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	for _, network := range []string{"tcp", "udp"} {
		if err := g.Reach(mine, network, dst); !errors.Is(err, ErrRefused) {
			t.Errorf("the peer over %s: %v", network, err)
		}
	}
	for name, ctx := range map[string]context.Context{"another device": as("u", "laptop"), "another user": as("v", "phone")} {
		if err := g.Reach(ctx, "tcp", dst); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := g.Reach(mine, "tcp", to(t, "203.0.113.7:443")); err != nil {
		t.Errorf("another port: %v", err)
	}
	now = now.Add(peersFor - time.Minute)
	if err := g.Reach(mine, "tcp", dst); !errors.Is(err, ErrRefused) {
		t.Errorf("a little before the end: %v", err)
	}
	now = now.Add(peersFor - time.Minute) // counted from the last time
	if err := g.Reach(mine, "tcp", dst); !errors.Is(err, ErrRefused) {
		t.Errorf("a while after the last time: %v", err)
	}
	now = now.Add(peersFor + time.Second)
	if err := g.Reach(mine, "tcp", dst); err != nil {
		t.Errorf("once it is over: %v", err)
	}
}

// A tracker over HTTP or TLS may be at an address that others are at too: that is not
// kept, only its name is refused.
func TestATrackersAddressIsNotKept(t *testing.T) {
	g := New(who, func(name string) bool { return name == "tracker.test" }, nil).By(everywhere)
	ctx, dst := as("u", "d"), to(t, "203.0.113.8:443")
	if _, err := show(g, ctx, "tcp", dst, hello(t, "tracker.test")); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	if err := g.Reach(ctx, "tcp", dst); err != nil {
		t.Errorf("the address: %v", err)
	}
	if err := g.Reach(ctx, "tcp", to(t, "tracker.test:443")); !errors.Is(err, ErrRefused) {
		t.Errorf("the name: %v", err)
	}
	if err := g.Reach(ctx, "tcp", to(t, "www.example.test:443")); err != nil {
		t.Errorf("another name: %v", err)
	}
}

// What is kept of a device, and of all together, has a bound; what is new is kept, as long
// as a device has any of its own to give for it; and what is over goes.
func TestWhatIsKeptHasABound(t *testing.T) {
	now := time.Now()
	g := New(who, nil, nil).By(everywhere)
	g.now = func() time.Time { return now }
	at := func(n int) transport.Address {
		return transport.AddressFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(n >> 8), byte(n)}), 6881))
	}
	ctx := as("u", "d")
	for n := range most + 50 {
		g.remember(ctx, at(n))
		if err := g.Reach(ctx, "tcp", at(n)); !errors.Is(err, ErrRefused) {
			t.Fatalf("the %dth, just kept: %v", n, err)
		}
	}
	if n := len(g.peers["u\x00d"]); n != most {
		t.Errorf("%d are kept of a device", n)
	}
	sum := func() (n int) {
		for _, m := range g.peers {
			n += len(m)
		}
		return n
	}
	for n := range mostOfAll/most + 4 {
		for i := range most {
			g.remember(as("u", fmt.Sprint("x", n)), at(i))
		}
	}
	if n := sum(); n != mostOfAll || g.kept != n {
		t.Errorf("%d are kept of all, and %d counted", n, g.kept)
	}
	if g.remember(ctx, at(20000)); !errors.Is(g.Reach(ctx, "tcp", at(20000)), ErrRefused) || sum() != mostOfAll {
		t.Errorf("a device that has some: what is new is not kept, or %d are", sum())
	}
	now = now.Add(peersFor + time.Second)
	late := as("u", "late")
	g.remember(late, at(1))
	if err := g.Reach(late, "tcp", at(1)); !errors.Is(err, ErrRefused) || sum() != 1 || g.kept != 1 || len(g.peers) != 1 {
		t.Errorf("once the others are over: %v, %d kept, %d counted, of %d devices", err, sum(), g.kept, len(g.peers))
	}
}

// The log has a line for a user whose torrents are refused, not one for each
// connection, and says no address.
func TestTheLogSaysWhoOnce(t *testing.T) {
	var out bytes.Buffer
	g := New(who, nil, slog.New(slog.NewTextHandler(&out, nil))).By(everywhere)
	for n := range 40 {
		show(g, as("ann", "d"), "udp", to(t, fmt.Sprintf("203.0.113.%d:6881", n+1)), []byte(dhtPing))
	}
	show(g, as("bob", "d"), "tcp", to(t, "203.0.113.99:6881"), []byte(peerHandshake))
	if s := out.String(); strings.Count(s, "\n") != 2 || strings.Count(s, "user=ann") != 1 || strings.Count(s, "user=bob") != 1 || strings.Contains(s, "203.0.113") {
		t.Errorf("the log:\n%s", s)
	}
	out.Reset()
	g.log.Flush()
	if s := out.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, "user=ann") || !strings.Contains(s, "more=39") {
		t.Errorf("the log, later:\n%s", s)
	}
}
