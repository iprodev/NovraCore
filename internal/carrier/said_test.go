// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// TestSaidOnceAWhile: resolvers set aside and answering again are said as
// one line a few seconds, and what the DNS way carried as one line every
// 30 s.
func TestSaidOnceAWhile(t *testing.T) {
	var buf bytes.Buffer
	p := &pool{log: slog.New(slog.NewTextHandler(&buf, nil)), services: newServiceSet(nil)}
	start := time.Unix(1e9, 0)
	p.say(start)
	for i := range 9 {
		p.said.aside("10.0.0." + string(rune('1'+i)) + ":53")
	}
	p.said.back("10.0.0.1:53")
	p.said.sent.Add(120)
	p.said.answered.Add(80)
	p.said.lost.Add(30)
	p.say(start.Add(time.Second))
	if buf.Len() != 0 {
		t.Fatalf("said before the while is over:\n%s", buf.String())
	}
	p.say(start.Add(sayResolversEvery))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "not_answering=9 answering_again=1") || !strings.Contains(lines[0], "and 3 more") {
		t.Fatalf("lines:\n%s", buf.String())
	}
	p.say(start.Add(sayWayEvery))
	lines = strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], "queries=120 answers=80 empty=0 lost=30 twins=false") || !strings.Contains(lines[1], "budget_all=50") {
		t.Fatalf("lines:\n%s", buf.String())
	}
	p.say(start.Add(2 * sayWayEvery))
	if n := strings.Count(buf.String(), "\n"); n != 2 {
		t.Errorf("said again with nothing to say:\n%s", buf.String())
	}
}
