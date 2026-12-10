// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/testpeer"
)

func TestSpeedAndFasterOverTheAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			w.Write(make([]byte, n))
		case "/__up":
			io.Copy(io.Discard, r.Body)
		}
	}))
	defer srv.Close()
	s := start(t)
	s.exits.Forward("speed.test:80", srv.Listener.Addr().String())
	c := s.client(t)
	if err := s.store.PutProfile(testpeer.ExitsProfile("home", "a"), false); err != nil {
		t.Fatal(err)
	}

	// Nothing to measure while idle.
	if err := c.Call(ctx, MethodSpeed, nil, nil); codeOf(err) != CodeInvalidState {
		t.Errorf("a speed test while idle: %v", err)
	}
	if err := c.Call(ctx, MethodFaster, nil, nil); codeOf(err) != CodeInvalidState {
		t.Errorf("a faster way while idle: %v", err)
	}

	if err := c.Call(ctx, MethodConnect, ConnectParams{Profile: "home"}, nil); err != nil {
		t.Fatal(err)
	}
	for {
		status, err := c.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if status.State == engine.StateConnected {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var r engine.SpeedResult
	if err := c.Call(ctx, MethodSpeed, SpeedParams{URL: "http://speed.test"}, &r); err != nil {
		t.Fatal(err)
	}
	if r.URL != "http://speed.test" || r.Chain != "fake-a > direct" || r.DownBytes == 0 || r.UpBytes == 0 {
		t.Errorf("measured %+v", r)
	}
	if err := c.Call(ctx, MethodSpeed, SpeedParams{URL: "speed.test"}, nil); codeOf(err) != CodeInvalidParams {
		t.Errorf("a speed test against no address: %v", err)
	}
	if err := c.Call(ctx, MethodSpeed, map[string]any{"seconds": 3}, nil); codeOf(err) != CodeInvalidParams {
		t.Errorf("a parameter there is not: %v", err)
	}
	// A chain that is not WARP over MASQUE.
	if err := c.Call(ctx, MethodFaster, nil, nil); codeOf(err) != CodeInvalid {
		t.Errorf("a faster way for the stand-in exit: %v", err)
	}
}
