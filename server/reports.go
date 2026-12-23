// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/session"
)

// Report is what a client told the server of how its ways did when it
// connected, with when, whose it was and the country it came from. The
// address it came from is not kept.
type Report struct {
	// Seq numbers the reports in the order they came, from 1: a panel
	// asks for those after the last it has.
	Seq     int64     `json:"seq"`
	Time    time.Time `json:"time"`
	User    string    `json:"user,omitempty"`
	Country string    `json:"country,omitempty"`
	// ASN and ISP are the network the client came from and its provider,
	// where the list of networks says (isps.go).
	ASN uint32 `json:"asn,omitempty"`
	ISP string `json:"isp,omitempty"`
	relay.Report
}

// keepReports is how many reports are kept, the newest.
const keepReports = 5000

// ReportsFile is the name of the file reports are kept in, beside the
// state file.
const ReportsFile = "reports.json"

// reports are the reports clients sent, the oldest first.
type reports struct {
	mu      sync.Mutex
	list    []Report
	seq     int64 // the last report's
	changed bool
}

func (r *reports) add(rep Report) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	rep.Seq = r.seq
	r.list = append(r.list, rep)
	if over := len(r.list) - keepReports; over > 0 {
		r.list = append(r.list[:0:0], r.list[over:]...)
	}
	r.changed = true
}

// since returns the reports numbered after seq and made after t, the
// oldest first.
func (r *reports) since(seq int64, t time.Time) []Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []Report{}
	for _, rep := range r.list {
		if rep.Seq > seq && rep.Time.After(t) {
			out = append(out, rep)
		}
	}
	return out
}

// recent returns the reports made after t.
func (r *reports) recent(t time.Time) []Report {
	return r.since(0, t)
}

func (r *reports) load(path string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []Report
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	if over := len(list) - keepReports; over > 0 {
		list = list[over:]
	}
	// Reports kept before they were numbered are numbered now.
	var seq int64
	for i := range list {
		if list[i].Seq <= seq {
			list[i].Seq = seq + 1
		}
		seq = list[i].Seq
	}
	r.mu.Lock()
	r.list, r.seq = list, seq
	r.mu.Unlock()
	return nil
}

// save writes the reports, if there are new ones.
func (r *reports) save(path string) error {
	r.mu.Lock()
	if !r.changed {
		r.mu.Unlock()
		return nil
	}
	b, err := json.Marshal(r.list)
	r.changed = false
	r.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// reportsPath is where reports are kept: beside the state file.
func (s *Server) reportsPath() string {
	return filepath.Join(filepath.Dir(s.started.statePath(s.dir)), ReportsFile)
}

// countries returns what tells the country of an address, read once, when
// first needed; nil if the lists cannot be read.
func (s *Server) countries() *geo.Countries {
	s.countriesOnce.Do(func() {
		data, _, err := geo.Files{Dir: s.dir}.Read(geo.KindIP)
		if err == nil {
			s.countriesOf, err = geo.NewCountries(data)
		}
		if err != nil {
			s.log.Warn("the countries reports come from cannot be told", "err", err)
		}
	})
	return s.countriesOf
}

// reportFor keeps a report a client sent in its session; false for one it
// is to send again later.
func (s *Server) reportFor(ctx context.Context, rep relay.Report) bool {
	p, ok := session.PassOf(ctx)
	if !ok {
		return false
	}
	user, from, ok := s.book.reporter(p)
	if !ok {
		return false
	}
	out := Report{Time: s.now().UTC().Truncate(time.Second), User: user, Report: rep}
	if from.IsValid() {
		out.Country = s.countries().Of(from)
		if n, ok := s.networkOf(from); ok {
			out.ASN, out.ISP = n.ASN, n.Name
		}
	}
	s.reports.add(out)
	return true
}

// Reports returns the reports clients sent numbered after seq and made
// after since, the oldest first.
func (s *Server) Reports(seq int64, since time.Time) []Report { return s.reports.since(seq, since) }

func (s *Server) apiReports(w http.ResponseWriter, r *http.Request) {
	var since time.Time
	if v := r.URL.Query().Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			reply(w, nil, badRequest("since: %v", err))
			return
		}
		since = t
	}
	var after int64
	if v := r.URL.Query().Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			reply(w, nil, badRequest("after is a report's number"))
			return
		}
		after = n
	}
	reply(w, map[string]any{"reports": s.Reports(after, since)}, nil)
}
