// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The panel that manages a server is noted in its file; an update is asked
// for only where the installer set the watcher up, and the request and the
// watcher's answer are where the watcher and the panel look for them.
func TestPanelAndUpdate(t *testing.T) {
	ts := startServer(t, nil)
	dir := filepath.Dir(ts.path)

	var st StatusView
	if _, err := ts.call("PUT", "/api/panel", map[string]string{"panel": "NovraPanel at 203.0.113.5"}, &st); err != nil || st.Panel != "NovraPanel at 203.0.113.5" || st.Updater {
		t.Fatalf("the panel: %+v, %v", st, err)
	}
	if f, err := ReadFile(ts.path); err != nil || f.Panel != "NovraPanel at 203.0.113.5" {
		t.Errorf("the file's panel: %v", err)
	}
	if code, _ := ts.call("PUT", "/api/panel", map[string]string{"panel": "a\nb"}, nil); code != http.StatusBadRequest {
		t.Errorf("a panel on two lines: %d", code)
	}

	// No watcher: refused, said why.
	if code, _ := ts.call("POST", "/api/update", map[string]string{}, nil); code != http.StatusConflict {
		t.Errorf("an update with no watcher: %d", code)
	}
	if err := os.WriteFile(filepath.Join(dir, UpdaterFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _ := ts.call("POST", "/api/update", map[string]string{"version": "1.2"}, nil); code != http.StatusBadRequest {
		t.Errorf("a version that is none: %d", code)
	}
	var u UpdateView
	if code, err := ts.call("POST", "/api/update", map[string]string{"version": "v0.27.0"}, &u); code != http.StatusAccepted || err != nil || !u.Can || u.Asked != "v0.27.0" {
		t.Fatalf("an update: %d %+v %v", code, u, err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, UpdateRequestFile)); strings.TrimSpace(string(raw)) != "v0.27.0" {
		t.Errorf("the request: %q", raw)
	}
	// The watcher does it and answers.
	os.Remove(filepath.Join(dir, UpdateRequestFile))
	done, _ := json.Marshal(UpdateResult{At: time.Now(), OK: true, Version: "v0.27.0"})
	os.WriteFile(filepath.Join(dir, UpdateResultFile), done, 0o644)
	u = UpdateView{}
	if _, err := ts.call("GET", "/api/update", nil, &u); err != nil || u.Asked != "" || u.Last == nil || !u.Last.OK || u.Last.Version != "v0.27.0" {
		t.Errorf("after: %+v, %v", u, err)
	}
	if _, err := ts.call("GET", "/api/status", nil, &st); err != nil || !st.Updater {
		t.Errorf("the status: %+v, %v", st, err)
	}
}
