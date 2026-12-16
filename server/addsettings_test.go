// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"net/http"
	"testing"
)

// A way is added with what else it can be changed in, in one request; a
// setting it cannot have refuses it whole.
func TestAWayAddedWithItsSettings(t *testing.T) {
	ts := startServer(t, nil)
	var before []WayView
	if _, err := ts.call("GET", "/api/inbounds", nil, &before); err != nil {
		t.Fatal(err)
	}
	fp, path, off := "firefox", "/my-own-path", true
	var w WayView
	code, err := ts.call("POST", "/api/inbounds", WaySpec{Type: "cdn", Host: "cdn.novra.test", Clean: []string{"104.16.1.2"},
		Settings: &ChangeWayRequest{Fingerprint: &fp, Path: &path, Forms: &[]string{"whole"}, Disabled: &off}}, &w)
	if err != nil || code != http.StatusCreated {
		t.Fatalf("%d %v", code, err)
	}
	if w.Fingerprint != "firefox" || w.Path != "/my-own-path" || len(w.Forms) != 1 || w.Forms[0] != "whole" || len(w.Clean) != 1 || w.Disabled {
		t.Fatalf("the way added: %+v", w)
	}
	bad := "netscape"
	if code, _ := ts.call("POST", "/api/inbounds", WaySpec{Type: "tls", Settings: &ChangeWayRequest{Fingerprint: &bad}}, nil); code != http.StatusBadRequest {
		t.Fatalf("a setting the way cannot have: %d", code)
	}
	if code, _ := ts.call("POST", "/api/inbounds", WaySpec{Type: "cdn", Host: "cdn.novra.test", Clean: []string{"cdn.example.org"}}, nil); code != http.StatusBadRequest {
		t.Fatalf("a name for a clean address: %d", code)
	}
	var after []WayView
	if _, err := ts.call("GET", "/api/inbounds", nil, &after); err != nil || len(after) != len(before)+1 {
		t.Fatalf("%d ways, then %d (%v)", len(before), len(after), err)
	}
}
