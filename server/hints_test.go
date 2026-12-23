// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/relay"
)

func try(way string, port int, ok bool, ms int) relay.Try {
	t := relay.Try{Way: way, Port: port, OK: ok}
	if ok {
		t.MS = ms
	} else {
		t.Why = "timeout"
	}
	return t
}

// Ways that worked on a network go first in its hints; a network is told
// when enough reports came from it, by its mobile codes, its provider and
// its country.
func TestHintsOf(t *testing.T) {
	var reports []Report
	now := time.Now()
	for i := range 4 {
		// Two days ago, and two in the last hours.
		at := now.Add(-48 * time.Hour)
		if i >= 2 {
			at = now.Add(-time.Hour)
		}
		reports = append(reports, Report{Time: at, Country: "IR", ASN: 44244, Report: relay.Report{Operator: "432-35", Tries: []relay.Try{
			try("quic", 443, false, 0), try("tls", 443, true, 300+i*100),
		}}})
	}
	reports = append(reports,
		Report{Country: "IR", ASN: 58224, Report: relay.Report{Tries: []relay.Try{try("quic", 443, true, 200)}}},
		Report{Country: "CN", Report: relay.Report{Tries: []relay.Try{try("dns", 0, true, 2000)}}},
	)
	h := hintsOf(reports, now.Add(-hintsRecent))
	irancell := h["432-35"]
	if len(irancell) != 2 || irancell[0].Way != "tls" || irancell[0].OK != 4 || irancell[0].MS != 500 || irancell[1].Way != "quic" || irancell[1].Failed != 4 {
		t.Fatalf("Irancell: %+v", irancell)
	}
	if irancell[0].RecentOK != 2 || irancell[1].RecentFailed != 2 || irancell[0].RecentFailed != 0 {
		t.Errorf("Irancell, lately: %+v", irancell)
	}
	if len(h["AS44244"]) != 2 || len(h["IR"]) != 2 {
		t.Errorf("by provider and country: %+v / %+v", h["AS44244"], h["IR"])
	}
	if ir := h["IR"]; ir[0].Way != "tls" || ir[1].OK != 1 || ir[1].Failed != 4 {
		t.Errorf("Iran: %+v", ir)
	}
	if _, told := h["AS58224"]; told {
		t.Error("a provider one report came from is told")
	}
	if _, told := h["CN"]; told {
		t.Error("a country one report came from is told")
	}
}

// A way that connected and was then stopped by the network did not work: in
// the hints it counts as one that failed.
func TestAChokedWayIsNoHint(t *testing.T) {
	var reports []Report
	now := time.Now()
	for range 4 {
		choked := try("reality", 443, true, 200)
		choked.Fate = relay.FateChoked
		healthy := try("webrtc", 443, true, 900)
		healthy.Fate = relay.FateHealthy
		reports = append(reports, Report{Time: now, Country: "IR", Report: relay.Report{Tries: []relay.Try{choked, healthy}}})
	}
	ir := hintsOf(reports, now.Add(-hintsRecent))["IR"]
	if len(ir) != 2 || ir[0].Way != "webrtc" || ir[0].OK != 4 || ir[0].MS != 900 || ir[1].OK != 0 || ir[1].Failed != 4 || ir[1].RecentFailed != 4 {
		t.Errorf("Iran: %+v", ir)
	}
}

// Reports are numbered, and asked for after a number; those kept before
// they were numbered are numbered when read.
func TestReportsNumbered(t *testing.T) {
	var r reports
	for range 3 {
		r.add(Report{Time: time.Now()})
	}
	if got := r.since(1, time.Time{}); len(got) != 2 || got[0].Seq != 2 || got[1].Seq != 3 {
		t.Fatalf("after 1: %+v", got)
	}
	path := filepath.Join(t.TempDir(), ReportsFile)
	os.WriteFile(path, []byte(`[{"time":"2026-12-12T10:00:00Z"},{"time":"2026-12-12T10:00:00Z"},{"seq":7,"time":"2026-12-12T10:00:01Z"}]`), 0o600)
	var old reports
	if err := old.load(path); err != nil {
		t.Fatal(err)
	}
	old.add(Report{Time: time.Now()})
	got := old.since(0, time.Time{})
	if got[0].Seq != 1 || got[1].Seq != 2 || got[2].Seq != 7 || got[3].Seq != 8 {
		t.Errorf("numbered: %d %d %d %d", got[0].Seq, got[1].Seq, got[2].Seq, got[3].Seq)
	}
}

// The list of networks is downloaded a while after the server starts, and
// names a provider.
func TestISPList(t *testing.T) {
	var gz bytes.Buffer
	z := gzip.NewWriter(&gz)
	z.Write([]byte("5.160.0.0\t5.160.255.255\t58224\tIR\tTCI\n"))
	z.Close()
	asked := make(chan struct{}, 1)
	list := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(gz.Bytes())
		select {
		case asked <- struct{}{}:
		default:
		}
	}))
	defer list.Close()
	saved := ispsFirst
	ispsFirst = 50 * time.Millisecond
	defer func() { ispsFirst = saved }()

	ts := startServer(t, func(f *File) { f.ISPList = list.URL + "/ip2asn.tsv.gz" })
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("the list was not downloaded")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if n, ok := ts.networkOf(netip.MustParseAddr("5.160.7.7")); ok {
			if n.ASN != 58224 || n.Name != "TCI" {
				t.Errorf("network: %+v", n)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no network named")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(ts.ispsPath()); err != nil {
		t.Errorf("the list is not kept: %v", err)
	}

	// Off, nothing is named.
	off := startServer(t, func(f *File) { f.ISPList = ISPListOff })
	os.WriteFile(off.ispsPath(), gz.Bytes(), 0o644)
	if _, ok := off.networkOf(netip.MustParseAddr("5.160.7.7")); ok {
		t.Error("a network named with the list off")
	}
	if err := (&File{ISPList: "http://example.com/list"}).Validate(); err == nil {
		t.Error("a list over plain HTTP elsewhere was taken")
	}
}
