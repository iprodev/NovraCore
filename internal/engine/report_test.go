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
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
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

	var done tried
	done.add(attempt{index: 0, took: 15 * time.Second, err: fmt.Errorf("reality: %w", context.DeadlineExceeded), phases: map[string]int{"connect": 120}})
	done.add(attempt{index: 3, took: time.Second, err: errors.New("no")})
	done.add(attempt{index: 4, took: time.Second, err: errors.New("no")})
	done.add(attempt{index: 2, took: 2 * time.Second, err: fmt.Errorf("x is up and %w: %w", errCarriesNothing, io.EOF)})
	done.add(attempt{index: 1, took: 640 * time.Millisecond, phases: map[string]int{"connect": 110, "handshake": 300, "up": 420}})

	r := done.report(chains, 1, "mobile 432-11")
	if r == nil {
		t.Fatal("no report")
	}
	want := []relay.Try{
		{Way: "reality", Port: 443, Why: "timeout", Phases: map[string]int{"connect": 120}},
		{Way: "dns", Why: "no_traffic"},
		{Way: "tls", Form: "pieces", Port: 8443, OK: true, MS: 640, Phases: map[string]int{"connect": 110, "handshake": 300, "up": 420}},
	}
	if !reflect.DeepEqual(r.Tries, want) || r.Operator != "432-11" || r.OS != runtime.GOOS || r.Engine == "" {
		t.Errorf("report: %+v", r)
	}
	if done.report(chains, 3, "") != nil {
		t.Error("a chain that is not a Novra server's has a report")
	}
	if r := done.report(chains, 1, "wifi 1a2b"); r == nil || r.Operator != "" {
		t.Errorf("operator off a mobile network: %+v", r)
	}
}

func TestWhy(t *testing.T) {
	for err, want := range map[error]string{
		&noise.RefusedError{Reason: noise.Expired}:                           "account",
		fmt.Errorf("a: %w", context.DeadlineExceeded):                        "timeout",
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
