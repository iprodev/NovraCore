// SPDX-License-Identifier: AGPL-3.0-or-later

package discover

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/dnswire"
)

// SplitItself returns chain c without where its link says that the tunnel's server is asked
// itself (carrier.ItselfKey), and that; the zero where it does not say.
func SplitItself(c config.Chain) (config.Chain, carrier.ItselfConfig) {
	var its carrier.ItselfConfig
	if c.Carrier.Type != carrier.DNSName {
		return c, its
	}
	var o struct {
		Resolvers []string          `json:"resolvers"`
		Records   map[string]string `json:"records"`
	}
	if json.Unmarshal(orEmpty(c.Carrier.Options), &o) != nil || len(o.Records) == 0 {
		return c, its
	}
	resolvers := map[carrier.Endpoint]bool{}
	for _, r := range o.Resolvers {
		if e, err := carrier.ParseResolver(r); err == nil {
			resolvers[e] = true
		}
	}
	for key := range o.Records {
		if e, err := carrier.ParseResolver(key); err != nil || resolvers[e] {
			continue // the record type a resolver of its own starts in
		}
		addr, names, err := carrier.ParseItselfKey(key)
		if err != nil || its.Addr.IsValid() && its.Addr.Compare(addr) < 0 {
			continue
		}
		if len(names) == 0 {
			names = hellos.DNSNames()
		}
		its = carrier.ItselfConfig{Addr: addr, Names: names}
		delete(o.Records, key)
	}
	if !its.Addr.IsValid() {
		return c, its
	}
	without, err := WithRecordHints(c, o.Records)
	if err != nil {
		return c, carrier.ItselfConfig{}
	}
	return without, its
}

// WithItself returns the chain with where its DNS carrier asks the tunnel's server itself,
// and what is known of that on this network.
func WithItself(c config.Chain, its carrier.ItselfConfig) (config.Chain, error) {
	if !its.Addr.IsValid() {
		return c, nil
	}
	o := map[string]any{"addr": its.Addr.String(), "names": its.Names}
	if its.Over != "" {
		o["over"] = its.Over
	}
	if !its.Until.IsZero() {
		o["until"] = its.Until.Unix()
	}
	if its.Fails > 0 {
		o["fails"] = its.Fails
	}
	st, err := withOption(c.Carrier, "itself", o)
	if err != nil {
		return c, err
	}
	c.Carrier = st
	return c, nil
}

// AskItself asks the tunnel's server itself, where its says, with queries of no session, and
// says what came of it: once it answered, or was given up, or ctx is done.
func AskItself(ctx context.Context, t Tunnel, its carrier.ItselfConfig) carrier.ItselfStats {
	zones := dnswire.OtherZones(its.Names, t.Zone)
	return carrier.AskItself(ctx, its, carrier.ItselfWire{
		Query: func() ([]byte, error) { return dnswire.ProbeQuery(t.Zone, t.Wire, dnswire.RecordTXT) },
		Rename: func(query []byte, name string) ([]byte, error) {
			for _, z := range zones {
				if z.String() == name {
					return dnswire.Rename(query, t.Zone, z)
				}
			}
			return nil, fmt.Errorf("discover: no query goes under %s", name)
		},
		Valid: func(resp []byte) bool {
			for _, z := range zones {
				if dnswire.CheckTunnelResponse(resp, z, dnswire.RecordTXT) == nil {
					return true
				}
			}
			return false
		},
	})
}
