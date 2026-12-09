// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// defaultCoverInterval is the average time between cover lookups.
const defaultCoverInterval = 5 * time.Second

// defaultCoverNames are names that devices look up all the time wherever
// they are: connectivity checks, time, and the largest services.
var defaultCoverNames = []string{
	"www.google.com", "www.gstatic.com", "connectivitycheck.gstatic.com", "clients3.google.com",
	"play.googleapis.com", "fonts.googleapis.com", "time.android.com", "www.youtube.com",
	"www.apple.com", "captive.apple.com", "time.apple.com", "www.icloud.com",
	"www.microsoft.com", "www.msftconnecttest.com", "www.bing.com", "www.wikipedia.org",
}

// coverTypes are the record types of cover lookups: what a browser asks
// for a host it is about to connect to.
var coverTypes = []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS}

// coverOptions configure cover traffic in a profile.
type coverOptions struct {
	// EveryMS is the average time between lookups (default 5000).
	EveryMS int `json:"every_ms"`
	// Names replace the built-in list of names to look up.
	Names []string `json:"names"`
}

// coverConfig is validated cover traffic: ordinary lookups sent to the
// resolvers in use at random intervals, so that tunnel queries are not the
// only thing they, and anyone watching, see from this device.
type coverConfig struct {
	every time.Duration
	names []dnsmessage.Name
}

func newCoverConfig(o coverOptions) (*coverConfig, error) {
	if o.EveryMS < 0 {
		return nil, fmt.Errorf("cover: every_ms must not be negative")
	}
	c := &coverConfig{every: time.Duration(o.EveryMS) * time.Millisecond}
	if c.every == 0 {
		c.every = defaultCoverInterval
	}
	names := o.Names
	if len(names) == 0 {
		names = defaultCoverNames
	}
	for _, s := range names {
		host := strings.TrimSuffix(strings.ToLower(s), ".")
		n, err := dnsmessage.NewName(host + ".")
		if err != nil || !validHostName(host) {
			return nil, fmt.Errorf("cover: %q is not a host name", s)
		}
		c.names = append(c.names, n)
	}
	return c, nil
}

// query builds a lookup of a random name, shaped like the tunnel's own
// queries: recursion desired, EDNS(0), a random ID.
func (c *coverConfig) query() ([]byte, error) {
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID: uint16(rand.Uint32()), RecursionDesired: true,
	})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{
		Name:  c.names[rand.IntN(len(c.names))],
		Type:  coverTypes[rand.IntN(len(coverTypes))],
		Class: dnsmessage.ClassINET,
	}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(coverPayloadSize, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return b.Finish()
}

// coverPayloadSize is the EDNS(0) payload size of cover lookups, the one
// tunnel queries advertise.
const coverPayloadSize = 1232

// coverLoop sends cover lookups until the pool is closed. Each goes to a
// resolver chosen like for a tunnel query, counts against its rate limit,
// and its answer is thrown away: it says nothing about how the resolver
// carries the tunnel, so it does not touch the score either.
func (p *pool) coverLoop() {
	for {
		wait := p.cover.every/2 + rand.N(p.cover.every)
		select {
		case <-time.After(wait):
		case <-p.ctx.Done():
			return
		}
		picked := p.pick(1, time.Now())
		if len(picked) == 0 {
			continue
		}
		query, err := p.cover.query()
		if err != nil {
			continue
		}
		r := picked[0]
		ctx, cancel := context.WithTimeout(p.ctx, p.timeout)
		r.client.Exchange(ctx, query)
		cancel()
		r.mu.Lock()
		r.cover++
		r.mu.Unlock()
	}
}
