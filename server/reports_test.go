// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/relay"
)

func TestReportsAreKeptAndBounded(t *testing.T) {
	var r reports
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := range keepReports + 10 {
		r.add(Report{Time: start.Add(time.Duration(i) * time.Second), Country: "IR", Report: relay.Report{Operator: "432-11"}})
	}
	all := r.since(0, time.Time{})
	if len(all) != keepReports || !all[0].Time.Equal(start.Add(10*time.Second)) {
		t.Fatalf("%d kept, the first of %v", len(all), all[0].Time)
	}
	path := filepath.Join(t.TempDir(), ReportsFile)
	if err := r.save(path); err != nil {
		t.Fatal(err)
	}
	var again reports
	if err := again.load(path); err != nil {
		t.Fatal(err)
	}
	if got := again.since(0, start.Add(time.Duration(keepReports+8)*time.Second)); len(got) != 1 || got[0].Operator != "432-11" || got[0].Country != "IR" {
		t.Errorf("read back: %+v", got)
	}
	if err := (&reports{}).load(filepath.Join(t.TempDir(), "none.json")); err != nil {
		t.Errorf("no file: %v", err)
	}
}
