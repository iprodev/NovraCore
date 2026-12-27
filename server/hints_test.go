// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/internal/config"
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
	h := hintsOf(reports, now.Add(-hintsRecent), nil)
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
	ir := hintsOf(reports, now.Add(-hintsRecent), nil)["IR"]
	if len(ir) != 2 || ir[0].Way != "webrtc" || ir[0].OK != 4 || ir[0].MS != 900 || ir[1].OK != 0 || ir[1].Failed != 4 || ir[1].RecentFailed != 4 {
		t.Errorf("Iran: %+v", ir)
	}
}

// How a way did that begins with what is written for a network counts for that network as
// long as the same is written there: not what a client's user wrote, nor what was written
// before.
func TestHintsOfWhatIsWrittenNow(t *testing.T) {
	one := func(name string) []firsts.Beginning {
		return []firsts.Beginning{{Name: name, Packets: []string{"<n>"}}}
	}
	given := &firsts.Given{All: one("for all"), By: map[string][]firsts.Beginning{"432-11": one("now"), "IR": one("iran")}}
	now := time.Now()
	report := func(operator, country string, list []firsts.Beginning, ok bool) Report {
		own := try("xhttp", 443, ok, 300)
		own.Form, own.Texts = "h3-own", firsts.Digest(list)
		return Report{Time: now, Country: country, Report: relay.Report{Operator: operator, Tries: []relay.Try{own, try("tls", 443, true, 200)}}}
	}
	var reports []Report
	for range 3 {
		reports = append(reports, report("432-11", "IR", one("before"), false), report("432-11", "IR", one("now"), true), report("432-35", "IR", one("iran"), false),
			report("432-35", "IR", one("the user's own"), true), report("", "DE", one("for all"), true), report("", "DE", nil, false))
	}
	of := func(h map[string][]relay.WayDid, k string) (ok, failed int) {
		for _, d := range h[k] {
			if d.Form == "h3-own" {
				return d.OK, d.Failed
			}
		}
		return -1, -1
	}
	h := hintsOf(reports, now.Add(-hintsRecent), given)
	for k, want := range map[string][2]int{"432-11": {3, 0}, "432-35": {0, 3}, "IR": {3, 3}, "DE": {3, 0}} {
		if ok, failed := of(h, k); ok != want[0] || failed != want[1] {
			t.Errorf("%s: %d and %d, want %v", k, ok, failed, want)
		}
	}
	if ok, _ := of(hintsOf(reports, now.Add(-hintsRecent), nil), "IR"); ok != -1 {
		t.Error("a way nothing is written for any more is told of")
	}
}

// What is written to go first is set over the API, kept in the file and told to clients;
// and what is wrong with a text, and where, is said.
func TestFirstsAreSet(t *testing.T) {
	ts := startServer(t, nil)
	var got firsts.Given
	if code, err := ts.call("GET", "/api/firsts", nil, &got); code != http.StatusOK || !got.Empty() {
		t.Fatalf("at first: %d %v %+v", code, err, got)
	}
	want := firsts.Given{All: []firsts.Beginning{{Name: "as before", Packets: []string{"<b 0d0a0d0a><t><r 24>"}}},
		By: map[string][]firsts.Beginning{"432-11": {{Name: "یک", Packets: []string{"<r 2><b 0x8580>", "<n>"}}}}}
	if code, err := ts.call("PUT", "/api/firsts", want, &got); code != http.StatusOK || !reflect.DeepEqual(got, want) {
		t.Fatalf("set: %d %v %+v", code, err, got)
	}
	if h := ts.hintsFor(context.Background()); h.Firsts == nil || !reflect.DeepEqual(*h.Firsts, want) {
		t.Errorf("clients are told %+v", h.Firsts)
	}
	if f, err := ReadFile(ts.path); err != nil || f.Firsts == nil || !reflect.DeepEqual(*f.Firsts, want) {
		t.Errorf("the file: %+v, %v", f.Firsts, err)
	}
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	if text, err := json.Marshal(p); err != nil || strings.Contains(string(text), "0d0a0d0a") {
		t.Errorf("the link has a text in it: %v", err)
	}
	bad := firsts.Given{By: map[string][]firsts.Beginning{"IR": {{Name: "a", Packets: []string{"<n>", "<b 0d0>"}}}}}
	if code, err := ts.call("PUT", "/api/firsts", bad, nil); code != http.StatusBadRequest || err == nil || !strings.Contains(err.Error(), `IR, beginning 1, packet 2, character 4: \"0d0\" is not pairs`) {
		t.Errorf("a wrong text: %d %v", code, err)
	}
	if code, err := ts.call("PUT", "/api/firsts", firsts.Given{}, &got); code != http.StatusOK || err != nil {
		t.Errorf("taken away: %d %v", code, err)
	}
	if f, err := ReadFile(ts.path); err != nil || f.Firsts != nil || ts.hintsFor(context.Background()).Firsts != nil {
		t.Errorf("the file, with nothing written: %+v, %v", f.Firsts, err)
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
