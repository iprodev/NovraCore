// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
)

func novraChain(t *testing.T, kind string, opts map[string]any) config.Chain {
	t.Helper()
	stage := func(m map[string]any) config.Stage {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var s config.Stage
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	so := map[string]any{"type": kind, "server_key": "c2VydmVy", "user_key": "dXNlcg"}
	for k, v := range opts {
		so[k] = v
	}
	sess := stage(so)
	return config.Chain{Exit: stage(map[string]any{"type": "relay"}), Session: &sess, Carrier: stage(map[string]any{"type": "direct"})}
}

// A QUIC way with its packets scrambled is told of apart from a plain one,
// with the form of its first packets as before; and scrambled TCP's second
// form apart from its first.
func TestAScrambledQUICWayIsToldApart(t *testing.T) {
	for _, c := range []struct {
		kind      string
		opts      map[string]any
		way, form string
	}{
		{"quic", map[string]any{"server": "s.example.org:443"}, "quic", ""},
		{"quic", map[string]any{"server": "s.example.org:443", "obfs": ""}, "quic", ""},
		{"quic", map[string]any{"server": "s.example.org:443", "obfs": "x"}, "quic-obfs", ""},
		{"quic", map[string]any{"server": "s.example.org:443", "obfs": "x", "first": "stun"}, "quic-obfs", "stun"},
		{"scrambled", map[string]any{"server": "s.example.org:443", "secret": "x"}, "scrambled", ""},
		{"scrambled", map[string]any{"server": "s.example.org:443", "secret": "x", "first": "uneven"}, "scrambled", "uneven"},
	} {
		try, ok := tryOf(novraChain(t, c.kind, c.opts), attempt{})
		if !ok || try.Way != c.way || try.Form != c.form || try.Port != 443 {
			t.Errorf("%s %v is told of as %q, %q, port %d", c.kind, c.opts, try.Way, try.Form, try.Port)
		}
	}
}

func TestReportOfWhatWasTried(t *testing.T) {
	chains := []config.Chain{
		novraChain(t, "reality", map[string]any{"server": "s1.example.org:443", "name": "www.example.com"}),
		novraChain(t, "tls", map[string]any{"server": "s1.example.org:8443", "fragment": true}),
		novraChain(t, "noise-kcp", nil),
		{Exit: config.Stage{Type: "warp-wg"}, Carrier: config.Stage{Type: "direct"}}, // not a Novra server's
	}
	other := novraChain(t, "tls", map[string]any{"server": "s2.example.org:443"})
	other.Session.Options = json.RawMessage(`{"type":"tls","server":"s2.example.org:443","server_key":"b3RoZXI","user_key":"dXNlcg"}`)
	chains = append(chains, other)

	e := New(Config{Memory: &keptMemory{}})
	on := &session{settings: config.DefaultSettings()}
	const network = "mobile 432-11"
	e.keepTry(on, network, chains[0], attempt{took: 15 * time.Second, err: fmt.Errorf("reality: %w", context.DeadlineExceeded), phases: map[string]int{"connect": 120}})
	e.keepTry(on, network, chains[3], attempt{took: time.Second, err: errors.New("no")})
	e.keepTry(on, network, chains[4], attempt{took: time.Second, err: errors.New("no")})
	e.keepTry(on, network, chains[2], attempt{took: 2 * time.Second, err: fmt.Errorf("x is up and %w: %w", errCarriesNothing, io.EOF)})
	e.keepTry(on, "wifi 1a2b", chains[0], attempt{took: 9 * time.Second, err: errGivenUp})
	e.keepTry(on, network, chains[1], attempt{took: 640 * time.Millisecond, phases: map[string]int{"connect": 110, "handshake": 300, "up": 420}})
	// A form this build does not know: the way was not tried.
	e.keepTry(on, network, chains[1], attempt{err: fmt.Errorf("chain: %w: json: unknown field", transport.ErrBadOptions)})

	// Kept between runs, one with nothing to add too.
	e.saveTries()
	e = New(Config{Memory: e.cfg.Memory})
	e.saveTries()
	e = New(Config{Memory: e.cfg.Memory})

	take := func(c config.Chain, network string, at time.Time) (tries []relay.Try) {
		for _, u := range e.takeTries(c.Peer(), network, at) {
			tries = append(tries, u.Try)
		}
		return tries
	}
	now := time.Now()
	want := []relay.Try{
		{Way: "reality", Port: 443, Why: "timeout", Phases: map[string]int{"connect": 120}},
		{Way: "dns", Why: "no_traffic"},
		{Way: "tls", Form: "pieces", Port: 8443, OK: true, MS: 640, Phases: map[string]int{"connect": 110, "handshake": 300, "up": 420}},
	}
	if got := take(chains[1], network, now); !reflect.DeepEqual(got, want) {
		t.Errorf("tries on the mobile network: %+v", got)
	}
	if got := take(chains[1], network, now); got != nil {
		t.Errorf("taken twice: %+v", got)
	}
	// Another server's, and another network's, wait for theirs; not for
	// ever.
	if got := take(other, network, now); len(got) != 1 || got[0].Port != 443 {
		t.Errorf("the other server's: %+v", got)
	}
	if got := take(chains[0], "wifi 1a2b", now.Add(untoldKept/2)); len(got) != 1 || got[0].Why != "given_up" {
		t.Errorf("the other network's: %+v", got)
	}
	e.keepTry(on, "", chains[0], attempt{took: 9 * time.Second, err: errGivenUp})
	if got := take(chains[0], "", now.Add(2*untoldUnnamed)); got != nil {
		t.Errorf("on some network without a name, two hours later: %+v", got)
	}
	on.settings.NoReport = true
	e.keepTry(on, network, chains[0], attempt{})
	if got := take(chains[0], network, now); got != nil {
		t.Errorf("kept when told not to report: %+v", got)
	}
}

// keptMemory is a KeptMemory in a map.
type keptMemory struct {
	memoryOf
	kept map[string]json.RawMessage
}

func (m *keptMemory) Keep(name string, raw json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.kept == nil {
		m.kept = map[string]json.RawMessage{}
	}
	m.kept[name] = raw
	return nil
}

func (m *keptMemory) Kept(name string) json.RawMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.kept[name]
}

func TestWhy(t *testing.T) {
	for err, want := range map[error]string{
		&noise.RefusedError{Reason: noise.Expired}:    "account",
		fmt.Errorf("a: %w", context.DeadlineExceeded): "timeout",
		errGivenUp: "given_up",
		&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}:                  "refused",
		&net.OpError{Op: "read", Err: syscall.ECONNRESET}:                    "reset",
		fmt.Errorf("handshake: %w", io.ErrUnexpectedEOF):                     "reset",
		&net.DNSError{Err: "no such host", Name: "s1.example.org"}:           "dns",
		errors.New("tls: first record does not look like a TLS handshake"):   "tls",
		errors.New("i/o timeout"):                                            "timeout",
		fmt.Errorf("x is up and %w: %w", errCarriesNothing, errors.New("y")): "no_traffic",
		errors.New("something else at 162.159.192.9"):                        "other",
		fmt.Errorf("TLS: %w: %w", carrier.ErrECHRejected, errors.New("tls")): "ech_rejected",
	} {
		if got := why(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}
