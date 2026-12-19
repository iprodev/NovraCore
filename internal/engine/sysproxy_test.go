// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/testpeer"
)

// The system's proxy, asked for, points at the session's HTTP proxy while
// it is up, stays as it is across a switch to the same addresses, and is
// put back when the session goes; where it cannot be set the session
// fails and frees its addresses.
func TestSystemProxy(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	var mu sync.Mutex
	var sets []ProxyAddrs
	restored := 0
	e := running(t, w, func(cfg *Config) {
		cfg.SystemProxy = func(a ProxyAddrs) (func(), error) {
			mu.Lock()
			defer mu.Unlock()
			sets = append(sets, a)
			return func() {
				mu.Lock()
				restored++
				mu.Unlock()
			}, nil
		}
	})
	settings := settingsFor()
	settings.HTTP = config.HTTPSettings{Listen: "127.0.0.1:0"}
	settings.SystemProxy = true
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	mu.Lock()
	if len(sets) != 1 || sets[0].HTTP != s.HTTP || sets[0].SOCKS != s.SOCKS5 || restored != 0 {
		t.Errorf("connected: set %+v, restored %d, status %+v", sets, restored, s)
	}
	mu.Unlock()

	// Another session on other addresses: the settings move with it.
	if err := e.Connect(ctx, profileOf("b"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s = await(t, e, StateConnected)
	mu.Lock()
	if len(sets) != 2 || restored != 1 || sets[1].HTTP != s.HTTP {
		t.Errorf("switched: set %+v, restored %d", sets, restored)
	}
	mu.Unlock()

	// Without the setting the next session lets go of them.
	settings.SystemProxy = false
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	mu.Lock()
	if len(sets) != 2 || restored != 2 {
		t.Errorf("without the setting: set %+v, restored %d", sets, restored)
	}
	mu.Unlock()

	settings.SystemProxy = true
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(sets) != 3 || restored != 3 {
		t.Errorf("disconnected: set %+v, restored %d", sets, restored)
	}
	mu.Unlock()

	refused := running(t, w, func(cfg *Config) {
		cfg.SystemProxy = func(ProxyAddrs) (func(), error) { return nil, errors.New("needs root") }
	})
	if err := refused.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err == nil || !strings.Contains(err.Error(), "needs root") {
		t.Errorf("settings that cannot be set: %v", err)
	}
	if s := refused.Status(); s.State != StateFailed {
		t.Errorf("after: %+v", s)
	}
	none := running(t, w, nil)
	if err := none.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); !errors.Is(err, ErrNoSystemProxy) {
		t.Errorf("without a way to set them: %v", err)
	}
}
