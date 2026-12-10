// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/testpeer"
)

// speedServer is a stand-in for Cloudflare's speed test: GET
// /__down?bytes=n answers n bytes, POST /__up takes what is sent. With a
// rate, each request moves about that many bytes a second; with a gate,
// the first small request waits for it to be closed.
func speedServer(t *testing.T, rate int, gate chan struct{}) *httptest.Server {
	t.Helper()
	const piece = 32 << 10
	pause := time.Duration(0)
	if rate > 0 {
		pause = time.Duration(float64(piece) / float64(rate) * float64(time.Second))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Meta-Colo", "TST")
		w.Header().Set("Server-Timing", "cfSpeedEdge;dur=1, cfSpeedWorker;dur=2.5")
		switch r.URL.Path {
		case "/__down":
			n, err := strconv.Atoi(r.URL.Query().Get("bytes"))
			if err != nil || n < 0 || n > 99_999_999 {
				http.Error(w, "bytes", http.StatusBadRequest)
				return
			}
			if n == 0 && gate != nil {
				<-gate
			}
			w.Header().Set("Content-Length", strconv.Itoa(n))
			buf := make([]byte, piece)
			for n > 0 {
				k := min(n, piece)
				if _, err := w.Write(buf[:k]); err != nil {
					return
				}
				n -= k
				time.Sleep(pause)
			}
		case "/__up":
			buf := make([]byte, piece)
			for {
				if _, err := io.ReadFull(r.Body, buf); err != nil {
					break
				}
				time.Sleep(pause)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// connectedTo returns an engine connected through a stand-in exit, whose
// streams to speed.test:80 reach srv.
func connectedTo(t *testing.T, srv *httptest.Server) *Engine {
	t.Helper()
	w := testpeer.NewExits()
	w.Forward("speed.test:80", srv.Listener.Addr().String())
	e := running(t, w, nil)
	if err := e.Connect(context.Background(), profileOf("a"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	return e
}

func TestSpeed(t *testing.T) {
	ctx := context.Background()
	e := connectedTo(t, speedServer(t, 0, nil))
	r, err := e.Speed(ctx, SpeedOptions{URL: "http://speed.test/", Down: 300 * time.Millisecond, Up: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if r.URL != "http://speed.test" || r.Colo != "TST" || r.Chain != "fake-a > direct" || r.Network != "net-1" {
		t.Errorf("what was measured: %+v", r)
	}
	if r.DownBytes == 0 || r.DownBPS == 0 || r.UpBytes == 0 || r.UpBPS == 0 || r.DownError != "" || r.UpError != "" {
		t.Errorf("the rates: %+v", r)
	}
	if r.LatencyMS < 0 || r.LatencyMS > 1000 || r.JitterMS < 0 {
		t.Errorf("the latency: %+v", r)
	}
	// What went through the tunnel is counted as anything is.
	if s := e.Status(); s.BytesReceived < uint64(r.DownBytes) || s.BytesSent < uint64(r.UpBytes) {
		t.Errorf("counted %d received and %d sent, measured %d and %d", s.BytesReceived, s.BytesSent, r.DownBytes, r.UpBytes)
	}
}

// The rates measured are those of the path: here, two connections that
// each move about 2 MB a second, 32 Mbit/s in all.
func TestSpeedMeasuresTheRate(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a few seconds")
	}
	ctx := context.Background()
	const rate = 2 << 20
	e := connectedTo(t, speedServer(t, rate, nil))
	r, err := e.Speed(ctx, SpeedOptions{URL: "http://speed.test", Streams: 2, Down: 1500 * time.Millisecond, Up: 1500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	want := int64(2 * rate * 8)
	t.Logf("down %s, up %s, latency %d ms; about %s each way", mbit(r.DownBPS), mbit(r.UpBPS), r.LatencyMS, mbit(want))
	for name, got := range map[string]int64{"down": r.DownBPS, "up": r.UpBPS} {
		if got < want/2 || got > want*5/4 {
			t.Errorf("%s: %s, not about %s", name, mbit(got), mbit(want))
		}
	}
}

func TestSpeedRefused(t *testing.T) {
	ctx := context.Background()
	gate := make(chan struct{})
	e := connectedTo(t, speedServer(t, 0, gate))
	if _, err := e.Speed(ctx, SpeedOptions{URL: "ftp://speed.test"}); err == nil {
		t.Error("measured against an address that is not http")
	}
	if _, err := e.Speed(ctx, SpeedOptions{URL: "http://speed.test/?x=1"}); err == nil {
		t.Error("measured against an address with a query")
	}

	// One at a time.
	done := make(chan error, 1)
	go func() {
		_, err := e.Speed(ctx, SpeedOptions{URL: "http://speed.test", Down: 100 * time.Millisecond, Up: 100 * time.Millisecond})
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !e.busy.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the first test did not start")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := e.Speed(ctx, SpeedOptions{URL: "http://speed.test"}); !errors.Is(err, ErrBusy) {
		t.Errorf("a second test at the same time: %v", err)
	}
	if _, err := e.Faster(ctx); !errors.Is(err, ErrBusy) {
		t.Errorf("a search for a faster way during a test: %v", err)
	}
	close(gate)
	if err := <-done; err != nil {
		t.Errorf("the first test: %v", err)
	}

	// The stand-in exit is not WARP over MASQUE.
	if _, err := e.Faster(ctx); !errors.Is(err, ErrNoFaster) {
		t.Errorf("a faster way for a chain that is not WARP over MASQUE: %v", err)
	}

	// A server that does not answer is said to.
	if _, err := e.Speed(ctx, SpeedOptions{URL: "http://nothing.test:80"}); err == nil {
		t.Error("measured against a server that is not there")
	}

	// Nothing to measure when nothing is connected.
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Speed(ctx, SpeedOptions{URL: "http://speed.test"}); !errors.Is(err, ErrNotConnected) {
		t.Errorf("measured with nothing connected: %v", err)
	}
	if _, err := e.Faster(ctx); !errors.Is(err, ErrNotConnected) {
		t.Errorf("looked for a faster way with nothing connected: %v", err)
	}
}

func TestServerTime(t *testing.T) {
	h := http.Header{}
	h.Add("Server-Timing", "cfSpeedEdge;dur=6, cfSpeedWorker;dur=19")
	h.Add("Server-Timing", `cfL4;desc="?proto=TCP&rtt=9195"`)
	if got := serverTime(h); got != 19*time.Millisecond {
		t.Errorf("%v", got)
	}
	if got := serverTime(http.Header{}); got != 0 {
		t.Errorf("with none: %v", got)
	}
}
