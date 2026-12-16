// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"path/filepath"
	"testing"
	"time"
)

// A week of history: minutes for two days, tens of minutes for a week,
// kept in a file across a restart.
func TestHistoryAWeekOnDisk(t *testing.T) {
	var h history
	start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	now := start
	// Three days, a point every 30 s (enough for the tiers).
	for now.Before(start.Add(72 * time.Hour)) {
		h.add(HistoryPoint{Time: now, CPU: 10, Load: 0.5, Up: 1000, DiskWrite: 2048, PacketsDown: 7})
		now = now.Add(30 * time.Second)
	}
	week := h.window(HistoryLongest, now, 0)
	if week.Step != 600 || len(week.Points) < 400 || len(week.Points) > 433 {
		t.Fatalf("a week: step %d, %d points", week.Step, len(week.Points))
	}
	day := h.window(86400, now, 0)
	if day.Step != 60 || len(day.Points) < 1430 || day.Points[0].DiskWrite != 2048 || day.Points[0].Load != 0.5 || day.Points[0].PacketsDown != 7 {
		t.Fatalf("a day: step %d, %d points, %+v", day.Step, len(day.Points), day.Points[0])
	}
	twoDays := h.window(2*86400, now, 0)
	if twoDays.Step != 60 || len(twoDays.Points) < 2870 {
		t.Fatalf("two days: step %d, %d points", twoDays.Step, len(twoDays.Points))
	}
	if few := h.window(HistoryLongest, now, 100); len(few.Points) > 100 || few.Step != 600*5 {
		t.Errorf("at most 100 points: step %d, %d points", few.Step, len(few.Points))
	}

	path := filepath.Join(t.TempDir(), HistoryFile)
	if err := h.save(path); err != nil {
		t.Fatal(err)
	}
	var again history
	if err := again.load(path, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := again.window(HistoryLongest, now.Add(time.Minute), 0); len(got.Points) < len(week.Points)-1 {
		t.Errorf("after a restart, a week of %d points, before %d", len(got.Points), len(week.Points))
	}
	// A week later, nothing of it is left.
	var late history
	if err := late.load(path, now.Add(8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := late.window(HistoryLongest, now.Add(8*24*time.Hour), 0); len(got.Points) != 0 {
		t.Errorf("a week later: %d points", len(got.Points))
	}
	if err := (&history{}).load(filepath.Join(t.TempDir(), "none"), now); err != nil {
		t.Errorf("no file yet: %v", err)
	}
}

func TestReadingsOfTheMachine(t *testing.T) {
	var s sampler
	r := s.rates()
	if r.now.at.IsZero() {
		t.Fatal("no reading")
	}
	rd, wr := diskCounts()
	t.Logf("cpu %.1f%%, packets in %d/s, disk read %d B, written %d B so far", r.cpu, r.pktIn, rd, wr)
	if l := loadNow(); l[0] < 0 {
		t.Errorf("load %v", l)
	}
	// And as the API gives them.
	ts := startServer(t, nil)
	var v SystemView
	if _, err := ts.call("GET", "/api/system", nil, &v); err != nil || v.DiskIO.ReadRate < 0 || v.Net.RecvPackets < 0 {
		t.Errorf("%+v %v", v, err)
	}
}
