// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// How many connections a device may have over a way is set as it runs, in the file and
// through the API: what is open stays open, the way has the number at once, and one that
// makes no sense is not taken.
func TestDeviceConnectionsAreSet(t *testing.T) {
	g := startGuarded(t, "127.0.0.1")
	held := dialFrom(t, "127.0.113.40", g.ssh)
	defer held.Close()
	held.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(held)
	r.ReadString('\n')
	set := func(n any, want int) (v WayView) {
		t.Helper()
		if code, err := g.call("PATCH", "/api/inbounds/1", map[string]any{"device_connections": n}, &v); code != want {
			t.Errorf("%v: %d %v", n, code, err)
		}
		return v
	}
	for _, n := range []any{-1, 1, 1001, "many"} {
		set(n, http.StatusBadRequest)
	}
	if v := set(16, http.StatusOK); v.DeviceConnections != 16 {
		t.Errorf("%+v", v)
	}
	f, err := ReadFile(g.path)
	if err != nil || f.Inbounds[0].DeviceConnections != 16 {
		t.Fatalf("the file: %+v %v", f, err)
	}
	if v := set(0, http.StatusOK); v.DeviceConnections != 0 {
		t.Errorf("%+v", v)
	}
	// It was the same way all along: what is open is not cut.
	held.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := r.ReadByte(); err != nil && !strings.Contains(err.Error(), "timeout") {
		t.Errorf("what was open is cut: %v", err)
	}
	if wayKey(Inbound{Type: InboundTLS, DeviceConnections: 8}) != wayKey(Inbound{Type: InboundTLS}) {
		t.Error("the way starts again as the number changes")
	}
	if err := (Inbound{Type: InboundTURN, Address: "192.0.2.1", Secret: strings.Repeat("a", 32), DeviceConnections: 4}).validate(); err == nil || !strings.Contains(err.Error(), "device_connections") {
		t.Errorf("of a TURN way: %v", err)
	}
}

// Whether clients learn how much a network lets a connection carry is said to each as it
// connects, where the owner turned it off.
func TestLearnIsSet(t *testing.T) {
	g := startGuarded(t, "127.0.0.1")
	var l Learn
	if code, err := g.call("GET", "/api/learn", nil, &l); code != http.StatusOK || l.Learn != "auto" {
		t.Fatalf("at first: %d %v %+v", code, err, l)
	}
	if h := g.hintsFor(context.Background()); h.Learn != "" {
		t.Errorf("clients are told %q", h.Learn)
	}
	if code, _ := g.call("PUT", "/api/learn", Learn{"sometimes"}, &l); code != http.StatusBadRequest {
		t.Errorf("sometimes: %d", code)
	}
	if code, err := g.call("PUT", "/api/learn", Learn{"off"}, &l); code != http.StatusOK || l.Learn != "off" {
		t.Errorf("off: %d %v %+v", code, err, l)
	}
	if f, err := ReadFile(g.path); err != nil || f.Learn != "off" {
		t.Errorf("the file: %q %v", f.Learn, err)
	}
	if h := g.hintsFor(context.Background()); h.Learn != "off" {
		t.Errorf("clients are told %q", h.Learn)
	}
	if code, err := g.call("PUT", "/api/learn", Learn{"auto"}, &l); code != http.StatusOK || l.Learn != "auto" {
		t.Errorf("on again: %d %v %+v", code, err, l)
	}
	if f, err := ReadFile(g.path); err != nil || f.Learn != "" {
		t.Errorf("the file: %q %v", f.Learn, err)
	}
}
