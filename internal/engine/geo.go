// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

const (
	// geoTimeout bounds one download.
	geoTimeout = 5 * time.Minute
	// geoCheckEvery is how often a session sees whether its lists are
	// due to be downloaded again (routing.geo.every_h).
	geoCheckEvery = 15 * time.Minute
)

// Router makes a router of a routing section, with the lists the engine
// reads.
func (e *Engine) Router(c router.Config) (*router.Router, error) {
	return router.NewWith(c, router.Options{Geo: e.geoFiles()})
}

// GeoFiles says which list files the routing rules are read with.
func (e *Engine) GeoFiles() ([]geo.About, error) { return e.geoFiles().About() }

// ForgetGeo takes away the list file of a kind that was downloaded, so
// that the one built in is read again from the next connection on.
func (e *Engine) ForgetGeo(k geo.Kind) error { return e.geoFiles().Forget(k) }

// UpdateGeo downloads the list file of a kind from url, or from where the
// routing section says, or from geo.DefaultURL, and puts it in place of the one
// read until now. While a chain is up it is downloaded through the tunnel,
// and otherwise directly. The routing rules read it when connecting next.
func (e *Engine) UpdateGeo(ctx context.Context, k geo.Kind, url string, routing router.Config) (geo.Info, error) {
	if e.cfg.GeoDir == "" {
		return geo.Info{}, errors.New("engine: there is no directory to keep lists in")
	}
	if url == "" {
		url = routing.GeoURL(k)
	}
	ctx, cancel := context.WithTimeout(ctx, geoTimeout)
	defer cancel()
	return e.geoFiles().Update(ctx, e.geoClient(), k, url)
}

// geoClient is an HTTP client that goes through the tunnel while a chain
// is up, and directly otherwise.
func (e *Engine) geoClient() *http.Client {
	tunnel := e.out.carriesStreams()
	var direct carrier.Direct
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dst, err := transport.ParseAddress(addr)
		if err != nil {
			return nil, err
		}
		if tunnel {
			return e.out.DialStream(ctx, dst)
		}
		return direct.DialStream(ctx, dst)
	}
	return &http.Client{Transport: &http.Transport{
		DialContext:         dial,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 30 * time.Second,
	}}
}

// keepGeoFresh downloads the session's lists again, through the tunnel,
// each time they are older than the routing section says; until the
// session ends.
func (e *Engine) keepGeoFresh(s *session) {
	g := s.settings.Routing.Geo
	if g == nil || g.EveryH <= 0 || e.cfg.GeoDir == "" {
		return
	}
	every := time.Duration(g.EveryH) * time.Hour
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		// The first look is soon after connecting.
		t := time.NewTimer(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-t.C:
				t.Reset(geoCheckEvery)
			}
			if !e.out.carriesStreams() {
				continue
			}
			for _, k := range []geo.Kind{geo.KindSite, geo.KindIP} {
				if info, err := os.Stat(filepath.Join(e.cfg.GeoDir, string(k)+".dat")); err == nil && time.Since(info.ModTime()) < every {
					continue
				}
				got, err := e.UpdateGeo(s.ctx, k, "", s.settings.Routing)
				if err != nil {
					e.log.Warn("a list could not be downloaded", "kind", string(k), "err", err)
					continue
				}
				e.log.Info("a list was downloaded; the rules read it when connecting next", "kind", string(k), "url", got.URL, "tags", got.Tags)
			}
		}
	}()
}
