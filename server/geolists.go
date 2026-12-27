// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/geo"
)

// GeoLists are where the server's lists of sites and addresses come from,
// for the routing's geosite:, geoip: and ext: rules: downloaded into the
// directory of the file, checked, and renewed now and then. A list with
// no address is the one that comes with Novra.
type GeoLists struct {
	// SiteURL and IPURL are where geosite.dat and geoip.dat come from.
	SiteURL string `json:"site_url,omitempty"`
	IPURL   string `json:"ip_url,omitempty"`
	// Files are more lists, which rules name as ext:NAME:TAG.
	Files []GeoFile `json:"files,omitempty"`
	// EveryH is how many hours apart they are downloaded again: 24 if 0;
	// never if -1.
	EveryH int `json:"every_h,omitempty"`
}

// GeoFile is a list rules name by its file's name.
type GeoFile struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// MaxGeoFiles is how many more lists there may be.
const MaxGeoFiles = 8

func (g *GeoLists) every() time.Duration {
	switch {
	case g == nil || g.EveryH == 0:
		return 24 * time.Hour
	case g.EveryH < 0:
		return 0
	}
	return time.Duration(g.EveryH) * time.Hour
}

// Validate checks the lists' addresses and names.
func (g *GeoLists) Validate() error {
	if g == nil {
		return nil
	}
	check := func(what, u string) error {
		if u == "" {
			return nil
		}
		p, err := url.Parse(u)
		if err != nil || p.Host == "" || (p.Scheme != "https" && !(p.Scheme == "http" && isLoopbackHost(p.Hostname()))) {
			return fmt.Errorf("geo: %s: an https address", what)
		}
		return nil
	}
	if err := check("site_url", g.SiteURL); err != nil {
		return err
	}
	if err := check("ip_url", g.IPURL); err != nil {
		return err
	}
	if g.EveryH < -1 || g.EveryH > 24*30 {
		return errors.New("geo: every_h: hours from 1 to 720, 0 for a day, -1 for never")
	}
	if len(g.Files) > MaxGeoFiles {
		return fmt.Errorf("geo: files: at most %d", MaxGeoFiles)
	}
	var names []string
	for _, f := range g.Files {
		if err := geo.CheckExtName(f.Name); err != nil {
			return err
		}
		if slices.Contains(names, f.Name) {
			return fmt.Errorf("geo: files: %q twice", f.Name)
		}
		names = append(names, f.Name)
		if f.URL == "" {
			return fmt.Errorf("geo: files: %q has no address", f.Name)
		}
		if err := check("files", f.URL); err != nil {
			return err
		}
	}
	return nil
}

// GeoFileView is a list file as the server has it.
type GeoFileView struct {
	// Name is geosite.dat, geoip.dat, or one of Files.
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
	// Kind is "geosite" or "geoip"; Origin, "built in" or the file.
	Kind     string    `json:"kind,omitempty"`
	Origin   string    `json:"origin,omitempty"`
	Size     int       `json:"size,omitempty"`
	Tags     int       `json:"tags,omitempty"`
	Modified time.Time `json:"modified,omitzero"`
	// Error is why the last download failed, if it did.
	Error string `json:"error,omitempty"`
}

// GeoView is the server's lists: where they come from, and as it has them.
type GeoView struct {
	Lists GeoLists      `json:"lists"`
	Files []GeoFileView `json:"files"`
	// Updated is when they were last downloaded; Next, when they will be.
	Updated time.Time `json:"updated,omitzero"`
	Next    time.Time `json:"next,omitzero"`
}

// geoState is what the server knows of its downloads.
type geoState struct {
	mu      sync.Mutex
	updated time.Time
	errs    map[string]string
	busy    sync.Mutex
}

// Geo is the server's lists.
func (s *Server) Geo() GeoView {
	f := s.File()
	var lists GeoLists
	if f.Geo != nil {
		lists = *f.Geo
	}
	files := geo.Files{Dir: s.dir}
	s.geo.mu.Lock()
	errs := maps(s.geo.errs)
	updated := s.geo.updated
	s.geo.mu.Unlock()
	v := GeoView{Lists: lists, Updated: updated}
	if about, err := files.About(); err == nil {
		for _, a := range about {
			fv := GeoFileView{Name: string(a.Kind) + ".dat", Kind: string(a.Kind), Origin: a.Origin, Size: a.Size, Tags: a.Tags, Modified: a.Modified}
			if a.Kind == geo.KindSite {
				fv.URL = lists.SiteURL
			} else {
				fv.URL = lists.IPURL
			}
			fv.Error = errs[fv.Name]
			v.Files = append(v.Files, fv)
		}
	}
	for _, gf := range lists.Files {
		fv := GeoFileView{Name: gf.Name, URL: gf.URL, Error: errs[gf.Name]}
		if a, err := files.AboutFile(gf.Name); err == nil {
			fv.Kind, fv.Origin, fv.Size, fv.Tags, fv.Modified = string(a.Kind), a.Origin, a.Size, a.Tags, a.Modified
		}
		v.Files = append(v.Files, fv)
	}
	if every := lists.every(); every > 0 && !updated.IsZero() && (lists.SiteURL != "" || lists.IPURL != "" || len(lists.Files) > 0) {
		v.Next = updated.Add(every)
	}
	return v
}

func maps(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// SetGeo takes lists as the server's, writes them to the file, and
// downloads them at once: the routing reads them as soon as they are in.
func (s *Server) SetGeo(ctx context.Context, lists GeoLists) (GeoView, error) {
	if err := lists.Validate(); err != nil {
		return GeoView{}, badRequest("%v", err)
	}
	var next *GeoLists
	if lists.SiteURL != "" || lists.IPURL != "" || len(lists.Files) > 0 || lists.EveryH != 0 {
		next = &lists
	}
	before := s.File().Geo
	if _, err := s.change(func(f *File) error {
		// A list the routing names stays, or the routing would not read
		// when the server starts again.
		for _, name := range extNamed(f.Routing) {
			if !slices.ContainsFunc(lists.Files, func(gf GeoFile) bool { return gf.Name == name }) &&
				before != nil && slices.ContainsFunc(before.Files, func(gf GeoFile) bool { return gf.Name == name }) {
				return badRequest("geo: the routing names ext:%s: take it out of the routing first", name)
			}
		}
		f.Geo = next
		return nil
	}); err != nil {
		return GeoView{}, err
	}
	// Lists no longer named are taken away.
	files := geo.Files{Dir: s.dir}
	if before != nil {
		for _, old := range before.Files {
			if !slices.ContainsFunc(lists.Files, func(f GeoFile) bool { return f.Name == old.Name }) {
				files.RemoveExt(old.Name)
			}
		}
	}
	if lists.SiteURL == "" {
		files.Forget(geo.KindSite)
	}
	if lists.IPURL == "" {
		files.Forget(geo.KindIP)
	}
	s.UpdateGeo(ctx)
	return s.Geo(), nil
}

// extNamed are the list files a routing's rules name as ext:FILE:TAG.
func extNamed(r *Routing) []string {
	if r == nil {
		return nil
	}
	var out []string
	for _, rule := range r.Rules {
		for _, e := range slices.Concat(rule.Domain, rule.IP) {
			rest, ok := strings.CutPrefix(e, "ext:")
			if !ok {
				continue
			}
			if name, _, ok := strings.Cut(rest, ":"); ok && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// UpdateGeo downloads the lists the file names, puts in place those that
// read well, and has the routing read them; one that fails is left as it
// was, and says why.
func (s *Server) UpdateGeo(ctx context.Context) GeoView {
	s.geo.busy.Lock()
	defer s.geo.busy.Unlock()
	lists := s.File().Geo
	if lists == nil {
		s.reloadRouting()
		return s.Geo()
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	client := &http.Client{Timeout: 2 * time.Minute}
	files := geo.Files{Dir: s.dir}
	errs := map[string]string{}
	note := func(name string, err error) {
		if err != nil {
			errs[name] = err.Error()
			s.log.Warn("a list could not be downloaded", "list", name, "err", err)
		}
	}
	if lists.SiteURL != "" {
		_, err := files.Update(ctx, client, geo.KindSite, lists.SiteURL)
		note("geosite.dat", err)
	}
	if lists.IPURL != "" {
		_, err := files.Update(ctx, client, geo.KindIP, lists.IPURL)
		note("geoip.dat", err)
	}
	for _, gf := range lists.Files {
		_, err := files.UpdateExt(ctx, client, gf.Name, gf.URL)
		note(gf.Name, err)
	}
	if err := s.reloadRouting(); err != nil {
		errs["routing"] = err.Error()
	}
	s.geo.mu.Lock()
	s.geo.updated = s.now()
	s.geo.errs = errs
	s.geo.mu.Unlock()
	if len(errs) == 0 {
		s.log.Info("the lists were downloaded")
	}
	return s.Geo()
}

// reloadRouting has the relay read the routing's lists again.
func (s *Server) reloadRouting() error {
	exit, err := s.exitFor(s.File())
	if err != nil {
		s.log.Warn("the routing could not read the lists; it goes on with those it had", "err", err)
		return err
	}
	s.mu.Lock()
	s.exit = exit
	s.mu.Unlock()
	s.readTrackers()
	return nil
}

// keepGeo downloads the lists again when due, until ctx ends: first a
// minute after the server starts.
func (s *Server) keepGeo(ctx context.Context) {
	wait := time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 10 * time.Minute
		lists := s.File().Geo
		if lists == nil || (lists.SiteURL == "" && lists.IPURL == "" && len(lists.Files) == 0) {
			continue
		}
		every := lists.every()
		if every == 0 {
			continue
		}
		s.geo.mu.Lock()
		due := s.geo.updated.IsZero() || s.now().Sub(s.geo.updated) >= every
		s.geo.mu.Unlock()
		if due && s.geoStale(lists, every) {
			s.UpdateGeo(ctx)
		} else if due {
			s.geo.mu.Lock()
			s.geo.updated = s.newestGeo(lists)
			s.geo.mu.Unlock()
		}
	}
}

// geoStale reports whether a list the file names is missing, or older
// than every: after a restart, lists just downloaded are not again.
func (s *Server) geoStale(lists *GeoLists, every time.Duration) bool {
	files := geo.Files{Dir: s.dir}
	var names []string
	if lists.SiteURL != "" {
		names = append(names, "geosite.dat")
	}
	if lists.IPURL != "" {
		names = append(names, "geoip.dat")
	}
	for _, f := range lists.Files {
		names = append(names, f.Name)
	}
	for _, n := range names {
		a, err := files.AboutFile(n)
		if err != nil || s.now().Sub(a.Modified) >= every {
			return true
		}
	}
	return false
}

// newestGeo is when the oldest of the lists the file names was put there.
func (s *Server) newestGeo(lists *GeoLists) time.Time {
	files := geo.Files{Dir: s.dir}
	var oldest time.Time
	check := func(n string) {
		if a, err := files.AboutFile(n); err == nil && (oldest.IsZero() || a.Modified.Before(oldest)) {
			oldest = a.Modified
		}
	}
	if lists.SiteURL != "" {
		check("geosite.dat")
	}
	if lists.IPURL != "" {
		check("geoip.dat")
	}
	for _, f := range lists.Files {
		check(f.Name)
	}
	return oldest
}
