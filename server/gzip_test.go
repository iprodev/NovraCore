// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// raw asks the API with Accept-Encoding as given, and the answer as it
// came: not taken out of gzip.
func (ts *testServer) raw(t *testing.T, method, path, encoding string, body any) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, ts.api+path, r)
	req.Header.Set("Authorization", "Bearer "+ts.token)
	if encoding != "" {
		req.Header.Set("Accept-Encoding", encoding)
	}
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func TestAnswersCompressed(t *testing.T) {
	ts := startServer(t, nil)
	defer ts.stop()
	add := make([]NewUserRequest, 300)
	for i := range add {
		add[i] = NewUserRequest{Name: fmt.Sprintf("u%04d", i)}
	}
	if code, err := ts.call("POST", "/api/users/batch", BatchRequest{Add: add}, nil); err != nil {
		t.Fatal(code, err)
	}

	// The users: long, so compressed for one who takes gzip.
	resp, data := ts.raw(t, "GET", "/api/users", "gzip, deflate", nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "gzip" || resp.Header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var users []UserView
	if err := json.Unmarshal(plain, &users); err != nil || len(users) != 301 {
		t.Fatalf("%d users, %v", len(users), err)
	}
	if len(data)*4 > len(plain) {
		t.Fatalf("compressed %d of %d bytes", len(data), len(plain))
	}

	// Not for one who does not ask, or says no.
	for _, enc := range []string{"", "identity", "gzip;q=0", "br"} {
		resp, data := ts.raw(t, "GET", "/api/users", enc, nil)
		if resp.Header.Get("Content-Encoding") != "" || json.Unmarshal(data, &users) != nil {
			t.Fatalf("%q: %v", enc, resp.Header)
		}
	}

	// A short answer goes as it is, with its status; so do errors.
	resp, data = ts.raw(t, "GET", "/api/status", "gzip", nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "" || !json.Valid(data) {
		t.Fatalf("%d %v %s", resp.StatusCode, resp.Header, data)
	}
	resp, data = ts.raw(t, "POST", "/api/users", "gzip", NewUserRequest{Name: "new-one"})
	if resp.StatusCode != http.StatusCreated || !json.Valid(data) {
		t.Fatalf("%d %s", resp.StatusCode, data)
	}
	resp, _ = ts.raw(t, "GET", "/api/users/nobody", "gzip", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatal(resp.StatusCode)
	}

	// Go's client asks for gzip and takes it out by itself: what a panel
	// uses.
	if code, err := ts.call("GET", "/api/users", nil, &users); err != nil || len(users) != 302 {
		t.Fatal(code, err, len(users))
	}
}

func TestGzippedHoldsBack(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		for range 5 {
			w.Write(bytes.Repeat([]byte("a"), 500)) // the third write crosses gzipFrom
		}
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	serveCompressed(rec, req, h)
	if rec.Code != http.StatusAccepted || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal(rec.Code, rec.Header())
	}
	zr, _ := gzip.NewReader(rec.Body)
	got, _ := io.ReadAll(zr)
	if len(got) != 2500 {
		t.Fatal(len(got))
	}

	none := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	rec = httptest.NewRecorder()
	serveCompressed(rec, req, none)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 || rec.Header().Get("Content-Encoding") != "" {
		t.Fatal(rec.Code, rec.Body.Len(), rec.Header())
	}
}

func TestWhereAmI(t *testing.T) {
	ts := startServer(t, func(f *File) { f.ISPList = ISPListOff })
	defer ts.stop()
	if c, _ := ts.whereAmI([]string{"10.1.2.3", "100.64.0.9", "8.8.8.8"}); c != "US" {
		t.Fatalf("country %q", c)
	}
	// Only private ones: none, unless the file names a public address.
	if c, p := ts.whereAmI([]string{"10.1.2.3"}); c != "" || p != "" {
		t.Fatal(c, p)
	}
	// One the lists do not know is passed over for the next.
	if c, _ := ts.whereAmI([]string{"192.0.2.2", "8.8.8.8"}); c != "US" {
		t.Fatalf("after a documentation address: %q", c)
	}
	for addr, public := range map[string]bool{"2001:4860:4860::8888": true, "fd00::1": false, "192.0.2.2": false, "198.18.0.1": false, "2001:db8::1": false, "1.1.1.1": true} {
		if publicAddr(netip.MustParseAddr(addr)) != public {
			t.Errorf("%s public: %v", addr, !public)
		}
	}
}
