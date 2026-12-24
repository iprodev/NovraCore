// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/testpeer"
)

// A change of network ends the wait between two rounds of connecting: a
// phone that was out of reach connects as soon as it is back, not when
// the back-off is over.
func TestANetworkChangeEndsTheWait(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	e.retryFirst = time.Minute
	w.Break("a", true)
	if err := e.Connect(ctx, profileOf("a"), settingsFor(), ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	// At once retryAtOnce times more, and then after a minute.
	deadline := time.Now().Add(5 * time.Second)
	for tries := 0; tries < 1+retryAtOnce; tries += len(strings.Fields(w.Builds())) {
		if time.Now().After(deadline) {
			t.Fatalf("%d attempts", tries)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := w.Builds(); got != "" {
		t.Fatalf("tried again within the minute's wait: %q", got)
	}
	w.Break("a", false)
	began := time.Now()
	e.Check()
	await(t, e, StateConnected)
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("connected %v after the network changed", took)
	}
}

// Bytes that come through the tunnel are news that it works: while they
// come, the tunnel is not asked; when they stop, it is again.
func TestBytesThatComeAreNews(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	if err := e.Connect(ctx, profileOf("a"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	conn, code := throughProxy(t, s.SOCKS5, "echo.test:80")
	if code != 0 {
		t.Fatalf("the proxy refused with %d", code)
	}
	defer conn.Close()
	asked := func() int {
		return len(slices.DeleteFunc(w.Reached(), func(at string) bool { return !strings.HasPrefix(at, "health.test") }))
	}
	asked()
	// A long download: bytes all the time, no new stream, for many
	// times the health check's interval (80 ms here).
	buf := make([]byte, 512)
	for end := time.Now().Add(800 * time.Millisecond); time.Now().Before(end); {
		conn.Write(buf)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := asked(); n != 0 {
		t.Errorf("the tunnel was asked %d times while bytes came through it", n)
	}
	time.Sleep(400 * time.Millisecond)
	if n := asked(); n == 0 {
		t.Error("the tunnel was not asked once the bytes stopped")
	}
}
