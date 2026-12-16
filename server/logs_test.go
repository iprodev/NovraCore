// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestLogsKeepsWhatIsLogged: lines at the level and above are kept, with
// their values as a text log writes them, and asked for after a line;
// the level changes at once; the oldest go past keepLines.
func TestLogsKeepsWhatIsLogged(t *testing.T) {
	var out bytes.Buffer
	logs := NewLogs(slog.LevelInfo)
	log := slog.New(logs.Handler(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.Debug("not kept")
	log.With("component", "tls").WithGroup("way").Info("serving", "listen", ":443", "note", "a b")
	log.Warn("a warning", slog.Duration("after", 1500*time.Millisecond))
	lines, last := logs.After(0, 0)
	if len(lines) != 2 || last != 2 {
		t.Fatalf("%d lines, last %d: %+v", len(lines), last, lines)
	}
	if lines[0].Level != "INFO" || lines[0].Msg != "serving" || lines[0].Attrs != `component=tls way.listen=:443 way.note="a b"` {
		t.Errorf("the first line: %+v", lines[0])
	}
	if lines[1].Level != "WARN" || lines[1].Attrs != "after=1.5s" {
		t.Errorf("the second line: %+v", lines[1])
	}
	if strings.Contains(out.String(), "not kept") || !strings.Contains(out.String(), "a warning") {
		t.Errorf("written: %s", out.String())
	}
	if more, _ := logs.After(last, 0); len(more) != 0 {
		t.Errorf("after the last line: %+v", more)
	}
	logs.SetLevel(slog.LevelDebug)
	log.Debug("kept now")
	if more, _ := logs.After(last, 0); len(more) != 1 || more[0].Msg != "kept now" || !strings.Contains(out.String(), "kept now") {
		t.Errorf("at debug: %+v", more)
	}
	for i := range keepLines + 10 {
		log.Info("line", "n", i)
	}
	all, last := logs.After(0, 0)
	if len(all) != keepLines || all[len(all)-1].Seq != last || all[0].Seq != last-keepLines+1 {
		t.Errorf("%d lines kept, %d to %d, last %d", len(all), all[0].Seq, all[len(all)-1].Seq, last)
	}
	if few, _ := logs.After(0, 10); len(few) != 10 || few[9].Seq != last {
		t.Errorf("the last ten: %d", len(few))
	}
	long := strings.Repeat("x", 4000)
	for range 1000 {
		log.Info("long", "v", long)
	}
	logs.mu.Lock()
	size := logs.size
	logs.mu.Unlock()
	if size > keepBytes {
		t.Errorf("%d bytes kept", size)
	}
}

// TestTheLogOverTheAPI: the API gives the log after a line, changes its
// level (into the file, too), and starts the program again where it can.
func TestTheLogOverTheAPI(t *testing.T) {
	first := startServer(t, nil)
	path := first.path
	first.stop()

	logs := NewLogs(slog.LevelInfo)
	var out lockedBuffer // the server's goroutines write as the test reads
	s, err := Open(path, slog.New(logs.Handler(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	if err != nil {
		t.Fatal(err)
	}
	s.UseLogs(logs)
	restarted := make(chan struct{}, 1)
	s.SetRestart(func() { restarted <- struct{}{} })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	ts := &testServer{Server: s, path: path, token: s.File().API.Token, api: "http://" + s.File().API.Listen, client: http.DefaultClient}
	for deadline := time.Now().Add(5 * time.Second); ; {
		if _, err := ts.call("GET", "/api/status", nil, nil); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the API does not answer")
		}
		time.Sleep(50 * time.Millisecond)
	}

	var got struct {
		Level string    `json:"level"`
		Lines []LogLine `json:"lines"`
		Last  uint64    `json:"last"`
	}
	if code, err := ts.call("GET", "/api/logs", nil, &got); code != 200 || err != nil {
		t.Fatalf("%d %v", code, err)
	}
	if got.Level != "info" || len(got.Lines) == 0 || got.Lines[len(got.Lines)-1].Seq != got.Last {
		t.Fatalf("the log: %+v", got)
	}
	var serving bool
	for _, l := range got.Lines {
		serving = serving || strings.HasPrefix(l.Msg, "serving")
	}
	if !serving {
		t.Errorf("no serving line in %+v", got.Lines)
	}
	if code, _ := ts.call("PUT", "/api/log", map[string]string{"level": "loud"}, nil); code != 400 {
		t.Errorf("a level that is none: %d", code)
	}
	if code, err := ts.call("PUT", "/api/log", map[string]string{"level": "debug"}, nil); code != 200 || err != nil {
		t.Fatalf("%d %v", code, err)
	}
	if f, err := ReadFile(path); err != nil || f.Log != "debug" {
		t.Errorf("the file's log: %q, %v", f.Log, err)
	}
	// How large its files may be: over the API, into the file.
	if code, _ := ts.call("PUT", "/api/log", map[string]int{"max_mb": 5000}, nil); code != 400 {
		t.Errorf("a size too large: %d", code)
	}
	var sized struct {
		MaxMB int64 `json:"max_mb"`
	}
	if code, err := ts.call("PUT", "/api/log", map[string]int{"max_mb": 50}, &sized); code != 200 || err != nil || sized.MaxMB != 50 {
		t.Fatalf("%d %v %+v", code, err, sized)
	}
	if f, err := ReadFile(path); err != nil || f.LogMax != 50 || f.Log != "debug" {
		t.Errorf("the file's log: %q %d, %v", f.Log, f.LogMax, err)
	}
	s.log.Debug("a debug line")
	after := got.Last
	// A session's lines say which way in and whose.
	link, err := s.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := connectWithin(t, link, 0, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ch.Close()
	tlsPort := s.File().Inbounds[0].Listen[strings.LastIndex(s.File().Inbounds[0].Listen, ":")+1:]
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), "way=tls:"+tlsPort); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no session's line names its way: %s", out.String())
		}
	}
	if !strings.Contains(out.String(), `msg="a session begins" component=session way=tls:`+tlsPort+" from=127.0.0.1:") {
		t.Errorf("the session's beginning: %s", out.String())
	}
	s.log.Debug("a debug line")
	if code, err := ts.call("GET", fmt.Sprintf("/api/logs?after=%d", after), nil, &got); code != 200 || err != nil {
		t.Fatalf("%d %v", code, err)
	}
	after = got.Last - 1
	if code, err := ts.call("GET", fmt.Sprintf("/api/logs?after=%d", after), nil, &got); code != 200 || err != nil {
		t.Fatalf("%d %v", code, err)
	}
	if got.Level != "debug" || len(got.Lines) == 0 || got.Lines[len(got.Lines)-1].Msg != "a debug line" || got.Lines[0].Seq <= after {
		t.Errorf("after %d: %+v", after, got)
	}
	var sys SystemView
	if code, err := ts.call("GET", "/api/system", nil, &sys); code != 200 || err != nil {
		t.Fatalf("%d %v", code, err)
	}
	if !sys.Process.CanRestart || sys.Process.Log != "debug" || sys.Process.Threads == 0 || sys.OnlineByWay == nil {
		t.Errorf("the system: %+v", sys.Process)
	}
	if code, _ := ts.call("POST", "/api/restart", nil, nil); code != http.StatusAccepted {
		t.Errorf("restart: %d", code)
	}
	select {
	case <-restarted:
	case <-time.After(3 * time.Second):
		t.Error("not started again")
	}
}

// TestNoLogNoRestart: a server given no log's keeper, and no way to start
// again, says so.
func TestNoLogNoRestart(t *testing.T) {
	ts := startServer(t, nil)
	if code, _ := ts.call("GET", "/api/logs", nil, nil); code != http.StatusNotFound {
		t.Errorf("the log: %d", code)
	}
	if code, _ := ts.call("POST", "/api/restart", nil, nil); code != http.StatusConflict {
		t.Errorf("restart: %d", code)
	}
}

// TestHistory: points every two seconds for an hour, minutes (averages
// and peaks) beyond.
func TestHistory(t *testing.T) {
	var h history
	start := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	for i := range 3 * 60 * 30 { // three hours of points, every two seconds
		at := start.Add(time.Duration(i) * historyEvery)
		cpu := 10.0
		if i%30 == 7 {
			cpu = 90 // one peak a minute
		}
		h.add(HistoryPoint{Time: at, CPU: cpu, Up: 1000, Down: int64(2000 + i%30), Online: 3})
	}
	now := start.Add(3 * time.Hour)
	short := h.window(120, now, 0)
	if short.Step != 2 || len(short.Points) < 58 || len(short.Points) > 61 {
		t.Errorf("two minutes: step %d, %d points", short.Step, len(short.Points))
	}
	hour := h.window(3600, now, 0)
	if hour.Step != 2 || len(hour.Points) != historyFine {
		t.Errorf("an hour: step %d, %d points", hour.Step, len(hour.Points))
	}
	day := h.window(86400, now, 0)
	if day.Step != 60 || len(day.Points) < 179 || len(day.Points) > 181 {
		t.Fatalf("a day: step %d, %d points", day.Step, len(day.Points))
	}
	m := day.Points[10]
	if m.CPUMax != 90 || m.CPU < 12 || m.CPU > 13 || m.Online != 3 || m.DownMax != 2029 {
		t.Errorf("a minute: %+v", m)
	}
	if h.window(0, now, 0).Step != 2 || h.window(10*86400, now, 0).Step != 600 {
		t.Error("windows outside the bounds")
	}
	// At most 300: each point is six, with their peaks.
	thin := h.window(3600, now, 300)
	if thin.Step != 12 || len(thin.Points) != 300 {
		t.Fatalf("an hour in 300: step %d, %d points", thin.Step, len(thin.Points))
	}
	var peak float64
	for _, p := range thin.Points {
		peak = max(peak, p.CPUMax)
	}
	if peak != 90 {
		t.Errorf("the peak, thinned: %v", peak)
	}
}

// The log in a file holds what is kept, at most as much as it may with
// the file before it; the size changes over the API and stays in the
// file.
func TestTheLogInAFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "novra-server.log")
	logs := NewLogs(slog.LevelDebug)
	if err := logs.ToFile(path, 64<<10); err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	log := slog.New(logs.Handler(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo})))
	for i := range 5000 {
		log.Debug("a way was lost", "n", i, "why", "it went silent")
	}
	first, _ := os.ReadFile(path)
	before, _ := os.ReadFile(path + ".1")
	if len(first)+len(before) > 64<<10 || len(before) == 0 {
		t.Errorf("the files: %d and %d bytes, at most %d", len(first), len(before), 64<<10)
	}
	if !strings.Contains(string(first), "DEBUG a way was lost n=4999 why=\"it went silent\"") {
		t.Errorf("the last line is not in the file: %q", string(first[max(0, len(first)-200):]))
	}
	if n := logs.FileSize(); n != int64(len(first)+len(before)) {
		t.Errorf("FileSize %d, the files %d", n, len(first)+len(before))
	}
	logs.SetFileMax(1 << 20)
	if logs.FileMax() != 1<<20 {
		t.Errorf("the most: %d", logs.FileMax())
	}
}

// lockedBuffer is a buffer written and read from several goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
