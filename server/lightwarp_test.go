// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// LightWarp beside the server: read and driven over its API, installed
// by the root helper.
func TestLightWarp(t *testing.T) {
	var asked []string
	lw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		asked = append(asked, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/api/status", "/api/check":
			w.Write([]byte(`{"count": 2, "up": 2, "healthy": 1, "pool_socks": "127.0.0.1:40000", "slots": [{"index": 1, "healthy": true, "exit_ip": "104.28.1.1"}, {"index": 2}]}`))
		case "/api/slots/2/replace":
			w.Write([]byte(`{"index": 2, "healthy": true}`))
		case "/api/slots/9/rotate":
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(`{"error": "no slot 9"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer lw.Close()
	addr := strings.TrimPrefix(lw.URL, "http://")
	ts := startServer(t, nil)

	var v LightWarpView
	if _, err := ts.call("GET", "/api/lightwarp", nil, &v); err != nil || v.Error == "" || v.Can || v.SOCKS != LightWarpSOCKS {
		t.Fatalf("none there: %+v %v", v, err)
	}
	v = LightWarpView{}
	if _, err := ts.call("PUT", "/api/lightwarp", map[string]any{"api": addr, "token": "tok", "renew_h": 24}, &v); err != nil {
		t.Fatal(err)
	}
	if v.Error != "" || !v.HasToken || v.Settings.Token != "" || v.Settings.RenewH != 24 {
		t.Fatalf("%+v", v)
	}
	var st struct {
		Healthy int `json:"healthy"`
	}
	if json.Unmarshal(v.Status, &st); st.Healthy != 1 {
		t.Errorf("its status: %s", v.Status)
	}
	// A token left out stays.
	v = LightWarpView{}
	if _, err := ts.call("PUT", "/api/lightwarp", map[string]any{"api": addr, "renew_h": 12}, &v); err != nil || v.Error != "" || !v.HasToken {
		t.Errorf("%+v %v", v, err)
	}
	var slot struct {
		Index int `json:"index"`
	}
	if _, err := ts.call("POST", "/api/lightwarp/slots/2/replace", nil, &slot); err != nil || slot.Index != 2 {
		t.Errorf("replace: %+v %v", slot, err)
	}
	if code, _ := ts.call("POST", "/api/lightwarp/slots/9/rotate", nil, nil); code != http.StatusConflict {
		t.Errorf("a slot it has not: %d", code)
	}
	if code, _ := ts.call("POST", "/api/lightwarp/slots/1/explode", nil, nil); code != 400 {
		t.Errorf("an action it has not: %d", code)
	}
	if _, err := ts.call("POST", "/api/lightwarp/check", nil, nil); err != nil {
		t.Error(err)
	}
	for _, bad := range []map[string]any{{"api": "10.0.0.1:9090"}, {"renew_h": 2}, {"token": "a b"}} {
		if code, _ := ts.call("PUT", "/api/lightwarp", bad, nil); code != 400 {
			t.Errorf("%v: %d", bad, code)
		}
	}

	// Installed by the root helper, when it does that.
	if code, _ := ts.call("POST", "/api/lightwarp/install", map[string]int{"count": 4}, nil); code != http.StatusConflict {
		t.Errorf("no helper: %d", code)
	}
	dir := filepath.Dir(ts.path)
	os.WriteFile(filepath.Join(dir, UpdaterFile), []byte("lightwarp\n"), 0o644)
	if code, _ := ts.call("POST", "/api/lightwarp/install", map[string]int{"count": 99}, nil); code != 400 {
		t.Errorf("too many: %d", code)
	}
	if _, err := ts.call("POST", "/api/lightwarp/install", map[string]int{"count": 4}, &v); err != nil || v.Asked != "4" || !v.Can {
		t.Fatalf("%+v %v", v, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, UpdateRequestFile)); string(b) != "lightwarp:4\n" {
		t.Errorf("the request: %q", b)
	}
	var u UpdateView
	if ts.call("GET", "/api/update", nil, &u); u.Asked != "" {
		t.Errorf("not an update: %+v", u)
	}
	if code, _ := ts.call("POST", "/api/update", map[string]string{"version": "latest"}, nil); code != http.StatusConflict {
		t.Errorf("an update while it is installed: %d", code)
	}
	os.Remove(filepath.Join(dir, UpdateRequestFile))
	os.WriteFile(filepath.Join(dir, LightWarpResultFile), []byte(`{"at": "2026-12-16T22:00:00Z", "ok": true, "version": "v1.4.0"}`), 0o644)
	if _, err := ts.call("POST", "/api/lightwarp/install", map[string]int{"count": 0}, &v); err != nil || v.Asked != "remove" || v.Last == nil || !v.Last.OK {
		t.Errorf("%+v %v", v, err)
	}
}
