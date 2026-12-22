// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/carrier"
)

// What the ECH of a name a CDN serves the server under is at: its DNS
// HTTPS record gives a configuration, or gives none (the CDN has ECH off
// for it), or was not to be had.
const (
	ECHOn     = "on"
	ECHOff    = "off"
	ECHFailed = "lookup_failed"
)

// ECHStatus is the ECH of a name that ways ask a CDN for.
type ECHStatus struct {
	Name  string `json:"name"`
	State string `json:"state"`
	// Public is the name seen on the way in place of it.
	Public string `json:"public,omitempty"`
	// Looked is when its record was last looked up.
	Looked time.Time `json:"looked"`
	// Error is why the last look failed.
	Error string `json:"error,omitempty"`
}

const (
	// echKeep is for how long a name's configuration is taken from the
	// last look; echRetry, how soon one that failed is made again.
	echKeep  = time.Hour
	echRetry = 5 * time.Minute
	echLook  = 10 * time.Second // for one look, at every resolver
)

// echResolvers are asked for the records, over HTTPS, all at once.
var echResolvers = []string{"https://cloudflare-dns.com/dns-query#1.1.1.1", "https://dns.google/dns-query#8.8.8.8", "https://dns.quad9.net/dns-query#9.9.9.9"}

// echBook is what is known of the ECH of the names ways ask CDNs for.
type echBook struct {
	look func(ctx context.Context, name string) (config []byte, err error)

	mu    sync.Mutex
	names map[string]*echName
	kick  chan struct{}
}

type echName struct {
	ECHStatus
	config []byte // the last that was found, kept while looks fail
}

func newECHBook() *echBook {
	return &echBook{look: lookupECH, names: map[string]*echName{}, kick: make(chan struct{}, 1)}
}

// cdnNames are the names a file's ways ask CDNs for, in lower case.
func cdnNames(f *File) []string {
	var names []string
	add := func(name string) {
		if name = strings.ToLower(name); name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, in := range f.Inbounds {
		if in.Disabled || !in.viaCDN() {
			continue
		}
		add(in.Host)
		for _, h := range in.Hosts {
			if !h.Off {
				add(h.Name)
			}
		}
	}
	return names
}

// configs are the configurations known now, by name.
func (b *echBook) configs() map[string][]byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string][]byte{}
	for name, n := range b.names {
		if n.config != nil {
			out[name] = n.config
		}
	}
	return out
}

// status is what is known of the names, of those that were looked up.
func (b *echBook) status(names []string) []ECHStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []ECHStatus
	for _, name := range names {
		if n := b.names[strings.ToLower(name)]; n != nil {
			out = append(out, n.ECHStatus)
		}
	}
	return out
}

// again has the names looked over now: the ways changed.
func (b *echBook) again() {
	select {
	case b.kick <- struct{}{}:
	default:
	}
}

// run looks the names up, as they come and then every hour, until ctx is
// done.
func (b *echBook) run(ctx context.Context, names func() []string, changed func(ECHStatus)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		b.refresh(ctx, names(), changed)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-b.kick:
		}
	}
}

// refresh looks up the names whose last look is over, and forgets those no
// way asks for any more; changed is called with each that has a
// configuration now and had none, or the other way about.
func (b *echBook) refresh(ctx context.Context, names []string, changed func(ECHStatus)) {
	now := time.Now()
	var due []string
	b.mu.Lock()
	for name := range b.names {
		if !slices.Contains(names, name) {
			delete(b.names, name)
		}
	}
	for _, name := range names {
		n := b.names[name]
		if n == nil || now.Sub(n.Looked) >= echKeep || n.State == ECHFailed && now.Sub(n.Looked) >= echRetry {
			due = append(due, name)
		}
	}
	b.mu.Unlock()
	var wg sync.WaitGroup
	for _, name := range due {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lctx, cancel := context.WithTimeout(ctx, echLook)
			defer cancel()
			config, err := b.look(lctx, name)
			if ctx.Err() != nil {
				return
			}
			if st, is := b.note(name, config, err); is && changed != nil {
				changed(st)
			}
		}()
	}
	wg.Wait()
}

// note keeps what a look at name came to, and reports whether it now has a
// configuration that had none, or none that had.
func (b *echBook) note(name string, config []byte, err error) (st ECHStatus, changed bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.names[name]
	if n == nil {
		n = &echName{ECHStatus: ECHStatus{Name: name}}
		b.names[name] = n
	}
	had := n.config != nil
	n.Looked, n.Error = time.Now(), ""
	switch {
	case err != nil:
		// What was found before still goes for the links: a client whose
		// configuration is old is given the new one by the CDN.
		n.State, n.Error = ECHFailed, err.Error()
		return n.ECHStatus, false
	case config == nil:
		n.State, n.Public, n.config = ECHOff, "", nil
	default:
		n.State, n.Public, n.config = ECHOn, carrier.ECHPublicName(config), config
	}
	return n.ECHStatus, had != (n.config != nil)
}

// lookupECH asks the resolvers for the HTTPS record of name, and returns
// the ECH configuration in it; nil if it has none.
func lookupECH(ctx context.Context, name string) ([]byte, error) {
	qname, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qname, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}}}
	query, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type answer struct {
		config []byte
		err    error
	}
	answers := make(chan answer, len(echResolvers))
	for _, r := range echResolvers {
		go func() {
			e, err := carrier.ParseResolver(r)
			if err != nil {
				answers <- answer{nil, err}
				return
			}
			c := carrier.NewClient(e, carrier.Options{Fingerprint: carrier.FingerprintGo})
			defer c.Close()
			resp, _, err := c.Exchange(ctx, query)
			if err != nil {
				answers <- answer{nil, err}
				return
			}
			config, err := echIn(resp)
			answers <- answer{config, err}
		}()
	}
	var errs []error
	for range echResolvers {
		a := <-answers
		if a.err == nil {
			return a.config, nil
		}
		errs = append(errs, a.err)
	}
	return nil, errors.Join(errs...)
}

// echIn is the ECH configuration in the HTTPS records of an answer; nil if
// they have none.
func echIn(resp []byte) ([]byte, error) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil, err
	}
	if h.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("the resolver answered %v", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if rh.Type != dnsmessage.TypeHTTPS {
			if err := p.SkipAnswer(); err != nil {
				return nil, err
			}
			continue
		}
		r, err := p.HTTPSResource()
		if err != nil {
			return nil, err
		}
		if v, ok := r.GetParam(dnsmessage.SVCParamECH); ok && len(v) > 4 {
			return slices.Clone(v), nil
		}
	}
}

// echOption is the "ech" option of a chain that asks for name with config.
func echOption(name string, config []byte) map[string]string {
	return map[string]string{strings.ToLower(name): base64.StdEncoding.EncodeToString(config)}
}
