// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"

	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/transport"
)

// maxChecked is how many destinations routing.check takes at once.
const maxChecked = 256

// makeRouter makes a router of a routing section, with the lists the
// engine reads.
func (s *Server) makeRouter(c router.Config) (*router.Router, error) {
	if s.Engine == nil {
		return router.NewWith(c, router.Options{Geo: s.geoFiles()})
	}
	return s.Engine.Router(c)
}

// geoFiles are the lists of the store, for a server without an engine,
// which keeps them in the same place.
func (s *Server) geoFiles() geo.Files {
	return geo.Files{Dir: filepath.Join(s.Store.Dir(), "geo")}
}

// routingCall runs the methods of routing and of the lists it reads.
func (s *Server) routingCall(ctx context.Context, method string, params json.RawMessage) (any, error) {
	switch method {
	case MethodRoutingImport:
		var p RoutingImportParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		raw := []byte(p.Xray)
		var text string
		if json.Unmarshal(p.Xray, &text) == nil {
			raw = []byte(text)
		}
		if len(raw) == 0 {
			return nil, invalidParams("xray: missing")
		}
		c, warnings, err := router.FromXray(raw, p.Outbounds)
		if err != nil {
			return nil, invalidParams("%v", err)
		}
		for _, id := range c.Outbounds() {
			if _, err := s.Store.Profile(id); errors.Is(err, store.ErrNotFound) {
				return nil, invalidParams("outbounds: there is no profile %q", id)
			} else if err != nil {
				return nil, err
			}
		}
		if _, err := s.makeRouter(c); err != nil {
			return nil, invalidParams("%v", err)
		}
		if p.Apply {
			settings, err := s.Store.Settings()
			if err != nil {
				return nil, err
			}
			// The user's lists and where lists are downloaded from stay:
			// the rest is the imported routing's.
			c.Lists, c.Geo = settings.Routing.Lists, settings.Routing.Geo
			settings.Routing = c
			if err := s.Store.PutSettings(settings); err != nil {
				return nil, err
			}
		}
		return RoutingImportResult{Routing: c, Warnings: warnings}, nil

	case MethodRoutingCheck:
		var p RoutingCheckParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if len(p.Destinations) == 0 || len(p.Destinations) > maxChecked {
			return nil, invalidParams("destinations: 1 to %d", maxChecked)
		}
		c := p.Routing
		if c == nil {
			settings, err := s.Store.Settings()
			if err != nil {
				return nil, err
			}
			c = &settings.Routing
		}
		rules, err := s.makeRouter(*c)
		if err != nil {
			return nil, invalidParams("routing.%v", err)
		}
		network := "tcp"
		if p.UDP {
			network = "udp"
		}
		result := RoutingCheckResult{Decisions: []RouteDecision{}}
		for _, text := range p.Destinations {
			dst, err := ParseDestination(text)
			if err != nil {
				return nil, invalidParams("destinations: %v", err)
			}
			d := rules.Decide(ctx, router.Query{Network: network, Dst: dst, Protocol: p.Protocol})
			result.Decisions = append(result.Decisions, RouteDecision{
				Destination: dst.String(), Network: network, Action: string(d.Action), Outbound: d.Outbound, Why: d.Why,
			})
		}
		return result, nil

	case MethodGeoInfo:
		if err := decode(params, &struct{}{}); err != nil {
			return nil, err
		}
		var files []geo.About
		var err error
		if s.Engine != nil {
			files, err = s.Engine.GeoFiles()
		} else {
			files, err = s.geoFiles().About()
		}
		if err != nil {
			return nil, err
		}
		return GeoInfoResult{Files: files, Countries: router.Countries(), Sources: geo.Sources()}, nil

	case MethodGeoReset:
		var p GeoResetParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		kinds := []geo.Kind{geo.KindSite, geo.KindIP}
		switch geo.Kind(p.Kind) {
		case "":
		case geo.KindSite, geo.KindIP:
			kinds = []geo.Kind{geo.Kind(p.Kind)}
		default:
			return nil, invalidParams("kind: %q is not geosite or geoip", p.Kind)
		}
		for _, k := range kinds {
			var err error
			if s.Engine != nil {
				err = s.Engine.ForgetGeo(k)
			} else {
				err = s.geoFiles().Forget(k)
			}
			if err != nil {
				return nil, err
			}
		}
		return nil, nil

	case MethodGeoUpdate:
		var p GeoUpdateParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		kinds := []geo.Kind{geo.KindSite, geo.KindIP}
		switch geo.Kind(p.Kind) {
		case "":
			if p.URL != "" {
				return nil, invalidParams("url: say which kind of list it is")
			}
		case geo.KindSite, geo.KindIP:
			kinds = []geo.Kind{geo.Kind(p.Kind)}
		default:
			return nil, invalidParams("kind: %q is not geosite or geoip", p.Kind)
		}
		if p.URL != "" {
			if err := checkedURL(p.URL); err != nil {
				return nil, invalidParams("url: %v", err)
			}
		}
		settings, err := s.Store.Settings()
		if err != nil {
			return nil, err
		}
		result := GeoUpdateResult{Updated: []geo.Info{}}
		for _, k := range kinds {
			var info geo.Info
			var err error
			if s.Engine != nil {
				info, err = s.Engine.UpdateGeo(ctx, k, p.URL, settings.Routing)
			} else {
				// Without an engine there is no tunnel to download
				// through.
				info, err = s.geoFiles().Update(ctx, http.DefaultClient, k, cmp.Or(p.URL, settings.Routing.GeoURL(k)))
			}
			if err != nil {
				return result, fmt.Errorf("%s: %w", k, err)
			}
			result.Updated = append(result.Updated, info)
		}
		return result, nil
	}
	return nil, &Error{Code: CodeNoMethod, Message: fmt.Sprintf("there is no method %q", method)}
}

// ParseDestination reads a destination of routing.check: a name or an
// address, with a port or without (443).
func ParseDestination(text string) (transport.Address, error) {
	if ip, err := netip.ParseAddr(text); err == nil {
		return transport.AddressFromAddrPort(netip.AddrPortFrom(ip, 443)), nil
	}
	dst, err := transport.ParseAddress(text)
	if errors.Is(err, transport.ErrMissingPort) {
		dst, err = transport.ParseAddress(net.JoinHostPort(text, "443"))
	}
	return dst, err
}

// checkedURL sees that a list is to be downloaded over http or https.
func checkedURL(text string) error {
	return router.Config{Geo: &router.GeoConfig{SiteURL: text}}.Validate()
}
