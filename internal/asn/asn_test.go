// SPDX-License-Identifier: AGPL-3.0-or-later

package asn

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

const list = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n" +
	"2.144.0.0\t2.144.127.255\t197207\tIR\tMCCI-AS\n" +
	"2.144.128.0\t2.144.255.255\t197207\tIR\tMCCI-AS\n" +
	"2.145.0.0\t2.145.255.255\t0\tNone\tNot routed\n" +
	"5.160.0.0\t5.160.255.255\t58224\tIR\tTCI\n" +
	"2a01:5ec0::\t2a01:5ec7:ffff:ffff:ffff:ffff:ffff:ffff\t44244\tIR\tIRANCELL-AS\n"

func TestLookup(t *testing.T) {
	db, err := Parse(strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	if db.Blocks() != 4 { // the two of MCI's are one
		t.Errorf("%d blocks", db.Blocks())
	}
	for addr, want := range map[string]Network{
		"1.0.0.1":          {13335, "CLOUDFLARENET"},
		"2.144.200.9":      {197207, "MCCI-AS"},
		"2.144.0.0":        {197207, "MCCI-AS"},
		"5.160.255.255":    {58224, "TCI"},
		"2a01:5ec3::42":    {44244, "IRANCELL-AS"},
		"::ffff:5.160.1.1": {58224, "TCI"},
		"2.145.1.1":        {}, // not routed
		"9.9.9.9":          {},
		"2a01:5ec8::1":     {},
		"0.0.0.1":          {},
	} {
		got, ok := db.Lookup(netip.MustParseAddr(addr))
		if got != want || ok != (want.ASN != 0) {
			t.Errorf("%s: %+v %v, want %+v", addr, got, ok, want)
		}
	}
}

func TestFetch(t *testing.T) {
	var gz bytes.Buffer
	z := gzip.NewWriter(&gz)
	z.Write([]byte(list))
	z.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/empty" {
			w.Write([]byte("\n"))
			return
		}
		w.Write(gz.Bytes())
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "asn.tsv.gz")
	if _, err := Fetch(context.Background(), srv.Client(), srv.URL+"/empty", path); err == nil {
		t.Error("an empty list was taken")
	}
	db, err := Fetch(context.Background(), srv.Client(), srv.URL+"/list", path)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := db.Lookup(netip.MustParseAddr("5.160.1.1")); n.ASN != 58224 {
		t.Errorf("fetched: %+v", n)
	}
	again, err := Open(path)
	if err != nil || again.Blocks() != db.Blocks() {
		t.Errorf("kept: %v, %v", again, err)
	}
}
