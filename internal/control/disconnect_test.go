// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/testpeer"
)

// An app says who asked it to disconnect, and the log has that in one line; nothing of it
// where there was no connection, and none but those there are may be named.
func TestTheLogSaysWhoDisconnected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := start(t)
	if err := s.store.PutProfile(testpeer.ExitsProfile("warp", "a"), false); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	srv := &Server{Engine: s.srv.Engine, Store: s.store, Logger: slog.New(slog.NewTextHandler(&said, nil))}
	ask := func(by string) error {
		raw, _ := json.Marshal(DisconnectParams{By: by})
		_, err := srv.Call(ctx, MethodDisconnect, raw)
		return err
	}
	for by, want := range map[string]string{"app": "the app's button", "notification": "the notification", "tile": "the quick settings tile", "phone": "onRevoke"} {
		if _, err := srv.Call(ctx, MethodConnect, json.RawMessage(`{"profile":"warp"}`)); err != nil {
			t.Fatal(err)
		}
		for srv.Engine.Status().State != engine.StateConnected {
			if ctx.Err() != nil {
				t.Fatal("not connected")
			}
			time.Sleep(10 * time.Millisecond)
		}
		said.Reset()
		if err := ask("someone"); codeOf(err) != CodeInvalidParams || srv.Engine.Status().State != engine.StateConnected || said.Len() > 0 {
			t.Errorf("one that there is not: %v, %s; %q", err, srv.Engine.Status().StateName, said.String())
		}
		if err := ask(by); err != nil {
			t.Fatal(err)
		}
		if got := said.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=INFO") || !strings.Contains(got, want) {
			t.Errorf("%s: %q", by, got)
		}
		said.Reset()
		if err := ask(by); err != nil || said.Len() > 0 {
			t.Errorf("%s, with nothing to disconnect: %v, %q", by, err, said.String())
		}
	}
}
