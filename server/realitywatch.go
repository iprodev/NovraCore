// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A reality way's target is a real site, which gets every connection that
// is not a client's. Where it stops answering, the way stops looking like
// it. The server checks each reality way's target now and then; one with
// spare targets and watch on is moved to the first spare that answers
// well after three checks in a row failed. A scan finds sites fit to be
// targets: TLS 1.3, X25519, a certificate that is good for their name,
// HTTP/2, the sooner the better.

// RealityCheck is what a check of a site found.
type RealityCheck struct {
	// Target is the site, as host:port; Name, the name asked for; IP,
	// where it answered.
	Target string `json:"target"`
	Name   string `json:"name"`
	IP     string `json:"ip,omitempty"`
	// Fit says whether it can be a reality way's target: TLS 1.3, an
	// X25519 key exchange and a certificate good for its name.
	Fit    bool   `json:"fit"`
	TLS13  bool   `json:"tls13"`
	H2     bool   `json:"h2"`
	X25519 bool   `json:"x25519"`
	Group  string `json:"group,omitempty"`
	// CertValid says whether its certificate is from an authority and
	// good for Name; Names are the names it is good for.
	CertValid bool      `json:"cert_valid"`
	Names     []string  `json:"names,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	NotAfter  time.Time `json:"not_after,omitzero"`
	// MS is how long the handshake took, from this server.
	MS int `json:"ms"`
	// Near says it is in this server's own network (its /24).
	Near   bool   `json:"near,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// RealityScan asks which sites could be targets.
type RealityScan struct {
	// Targets are sites, as host or host:port (443): DefaultRealityTargets
	// if none, and none if Near alone is asked.
	Targets []string `json:"targets,omitempty"`
	// Near asks also for sites in this server's own network (the /24 of
	// its address): the best targets, being where the server is.
	Near bool `json:"near,omitempty"`
}

// DefaultRealityTargets are well-known sites a scan checks when it is
// given none.
var DefaultRealityTargets = []string{
	"www.microsoft.com:443", "www.apple.com:443", "dl.google.com:443", "www.cloudflare.com:443",
	"www.amazon.com:443", "www.samsung.com:443", "www.nvidia.com:443", "www.intel.com:443",
	"www.oracle.com:443", "www.mozilla.org:443", "www.speedtest.net:443", "www.yahoo.com:443",
}

const (
	// MaxRealityScan is how many sites one scan checks at most.
	MaxRealityScan = 64
	// MaxSpares is how many spare targets a reality way may have.
	MaxSpares           = 10
	realityCheckTimeout = 5 * time.Second
	realityWatchEvery   = 10 * time.Minute
	// realityFailLimit is how many checks in a row fail before a watched
	// way is moved.
	realityFailLimit = 3
)

// realityRoots are the authorities a check trusts: the system's if nil
// (tests put their own).
var realityRoots *x509.CertPool

// checkReality checks site target (host:port), asking for name; at, if
// valid, is the address to reach it at instead of target's host.
func checkReality(ctx context.Context, target, name string, at netip.Addr) RealityCheck {
	c := RealityCheck{Target: target, Name: name}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		c.Reason = "not host:port"
		return c
	}
	dial := target
	if at.IsValid() {
		dial = net.JoinHostPort(at.String(), port)
	} else if ip := net.ParseIP(host); ip == nil {
		ctx, cancel := context.WithTimeout(ctx, realityCheckTimeout)
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		cancel()
		if err != nil || len(ips) == 0 {
			c.Reason = "the name was not found"
			return c
		}
		slices.SortStableFunc(ips, func(a, b netip.Addr) int { return cmp.Compare(boolInt(!a.Unmap().Is4()), boolInt(!b.Unmap().Is4())) })
		dial = net.JoinHostPort(ips[0].Unmap().String(), port)
	}
	if ap, err := netip.ParseAddrPort(dial); err == nil {
		c.IP = ap.Addr().String()
		if a := ap.Addr(); a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
			if realityRoots == nil {
				c.Reason = "a private address: not a site the world sees"
				return c
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, realityCheckTimeout)
	defer cancel()
	start := time.Now()
	d := tls.Dialer{Config: &tls.Config{
		ServerName:         name,
		NextProtos:         []string{"h2", "http/1.1"},
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		InsecureSkipVerify: true, // checked below, to say what is wrong
	}}
	conn, err := d.DialContext(ctx, "tcp", dial)
	if err != nil {
		c.Reason = "no TLS handshake: " + shortError(err)
		return c
	}
	defer conn.Close()
	c.MS = max(int(time.Since(start).Milliseconds()), 1)
	st := conn.(*tls.Conn).ConnectionState()
	c.TLS13 = st.Version == tls.VersionTLS13
	c.H2 = st.NegotiatedProtocol == "h2"
	c.X25519 = st.CurveID == tls.X25519 || st.CurveID == tls.X25519MLKEM768
	c.Group = st.CurveID.String()
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		c.Names = usableNames(leaf.DNSNames)
		c.Issuer = leaf.Issuer.CommonName
		if c.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
			c.Issuer = leaf.Issuer.Organization[0]
		}
		c.NotAfter = leaf.NotAfter
		inter := x509.NewCertPool()
		for _, ic := range st.PeerCertificates[1:] {
			inter.AddCert(ic)
		}
		_, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: realityRoots, Intermediates: inter})
		c.CertValid = err == nil
	}
	c.Fit = c.TLS13 && c.X25519 && c.CertValid
	switch {
	case !c.TLS13:
		c.Reason = "no TLS 1.3"
	case !c.X25519:
		c.Reason = "no X25519 key exchange"
	case !c.CertValid:
		c.Reason = "its certificate is not good for " + name
	}
	return c
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// shortError is an error's last part, what a person reads.
func shortError(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && i+2 < len(s) {
		s = s[i+2:]
	}
	return s
}

// usableNames are a certificate's names a client can ask for: no
// wildcards, at most 8.
func usableNames(names []string) []string {
	var out []string
	for _, n := range names {
		if !strings.Contains(n, "*") && n != "" {
			out = append(out, n)
		}
		if len(out) == 8 {
			break
		}
	}
	return out
}

// normalTarget is a site as host:port in lower case, 443 if no port.
func normalTarget(t string) (string, error) {
	t = strings.ToLower(strings.TrimSpace(t))
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	t = strings.TrimSuffix(t, "/")
	if t == "" || strings.ContainsAny(t, " /") {
		return "", fmt.Errorf("%q: a site, as host or host:port", t)
	}
	if _, _, err := net.SplitHostPort(t); err != nil {
		t = net.JoinHostPort(strings.Trim(t, "[]"), "443")
	}
	host, port, _ := net.SplitHostPort(t)
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || host == "" {
		return "", fmt.Errorf("%q: a site, as host or host:port", t)
	}
	return t, nil
}

// ScanReality checks sites, and sorts them: those fit first, those with
// HTTP/2 and near before the others, then the soonest.
func (s *Server) ScanReality(ctx context.Context, req RealityScan) ([]RealityCheck, error) {
	targets := req.Targets
	if len(targets) == 0 && !req.Near {
		targets = DefaultRealityTargets
	}
	type job struct {
		target, name string
		at           netip.Addr
		near         bool
	}
	var jobs []job
	seen := map[string]bool{}
	for _, t := range targets {
		n, err := normalTarget(t)
		if err != nil {
			return nil, badRequest("targets: %v", err)
		}
		if !seen[n] {
			seen[n] = true
			host, _, _ := net.SplitHostPort(n)
			jobs = append(jobs, job{target: n, name: host})
		}
	}
	if len(jobs) > MaxRealityScan {
		return nil, badRequest("targets: at most %d", MaxRealityScan)
	}
	var out []RealityCheck
	if req.Near {
		near, err := s.nearSites(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, near...)
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, j := range jobs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			c := checkReality(ctx, j.target, j.name, j.at)
			mu.Lock()
			out = append(out, c)
			mu.Unlock()
		})
	}
	wg.Wait()
	sortChecks(out)
	return out, nil
}

func sortChecks(out []RealityCheck) {
	slices.SortStableFunc(out, func(a, b RealityCheck) int {
		if c := cmp.Compare(boolInt(!a.Fit), boolInt(!b.Fit)); c != 0 {
			return c
		}
		if c := cmp.Compare(boolInt(!a.Near), boolInt(!b.Near)); c != 0 {
			return c
		}
		if c := cmp.Compare(boolInt(!a.H2), boolInt(!b.H2)); c != 0 {
			return c
		}
		if a.MS == 0 || b.MS == 0 {
			return cmp.Compare(boolInt(a.MS == 0), boolInt(b.MS == 0))
		}
		return cmp.Compare(a.MS, b.MS)
	})
}

// nearSites are sites in this server's own network: the addresses of the
// /24 of its first public IPv4 address that answer TLS on 443, each
// checked for the first name of its certificate.
func (s *Server) nearSites(ctx context.Context) ([]RealityCheck, error) {
	var own netip.Addr
	for _, a := range machineAddresses() {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() {
			own = ip
			break
		}
	}
	if !own.IsValid() {
		return nil, badRequest("near: this server has no public IPv4 address")
	}
	prefix := netip.PrefixFrom(own, 24).Masked()
	var mu sync.Mutex
	var out []RealityCheck
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for ip := prefix.Addr().Next(); prefix.Contains(ip) && ip.As4()[3] != 255; ip = ip.Next() {
		if ip == own {
			continue
		}
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			name := certName(ctx, ip)
			if name == "" {
				return
			}
			c := checkReality(ctx, net.JoinHostPort(ip.String(), "443"), name, ip)
			c.Near = true
			if c.Fit {
				mu.Lock()
				out = append(out, c)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return out, nil
}

// certName is the first usable name of the certificate an address gives
// when asked for none; "" if it gives none.
func certName(ctx context.Context, ip netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), "443"))
	if err != nil {
		return ""
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return ""
	}
	names := usableNames(st.PeerCertificates[0].DNSNames)
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

// RealityWatchView is how a reality way's target fares.
type RealityWatchView struct {
	N      int      `json:"n"`
	Target string   `json:"target"`
	Names  []string `json:"names"`
	Spares []string `json:"spares,omitempty"`
	Watch  bool     `json:"watch"`
	// Checked is when its target was last checked; OK, whether it
	// answered then; Failed, how many checks in a row failed.
	Checked time.Time     `json:"checked,omitzero"`
	OK      bool          `json:"ok"`
	Failed  int           `json:"failed"`
	Error   string        `json:"error,omitempty"`
	Moves   []RealityMove `json:"moves,omitempty"`
	Last    *RealityCheck `json:"last,omitempty"`
}

// RealityMove is a way moved to another target, or a try that found none.
type RealityMove struct {
	Time  time.Time `json:"time"`
	From  string    `json:"from"`
	To    string    `json:"to,omitempty"`
	Error string    `json:"error,omitempty"`
}

// realityState is what the watch knows of a way, by where it listens.
type realityState struct {
	checked time.Time
	ok      bool
	failed  int
	err     string
	last    *RealityCheck
	moves   []RealityMove
}

type realityWatch struct {
	mu    sync.Mutex
	byWay map[string]*realityState
}

func (w *realityWatch) state(key string) *realityState {
	if w.byWay == nil {
		w.byWay = map[string]*realityState{}
	}
	st := w.byWay[key]
	if st == nil {
		st = &realityState{}
		w.byWay[key] = st
	}
	return st
}

// RealityWatch is how each reality way's target fares.
func (s *Server) RealityWatch() []RealityWatchView {
	f := s.File()
	s.reality.mu.Lock()
	defer s.reality.mu.Unlock()
	var out []RealityWatchView
	for i, in := range f.Inbounds {
		if in.Type != InboundReality {
			continue
		}
		v := RealityWatchView{N: i + 1, Target: in.Target, Names: in.realityNames(), Spares: in.Spares, Watch: in.Watch}
		if st := s.reality.byWay[in.listen()]; st != nil {
			v.Checked, v.OK, v.Failed, v.Error, v.Last = st.checked, st.ok, st.failed, st.err, st.last
			v.Moves = slices.Clone(st.moves)
		}
		out = append(out, v)
	}
	return out
}

// keepRealityWatch checks the reality ways' targets every
// realityWatchEvery until ctx ends.
func (s *Server) keepRealityWatch(ctx context.Context) {
	t := time.NewTicker(realityWatchEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.checkRealityTargets(ctx)
		}
	}
}

// checkRealityTargets checks each reality way's target once, and moves a
// watched way whose target failed realityFailLimit times in a row.
func (s *Server) checkRealityTargets(ctx context.Context) {
	f := s.File()
	for _, in := range f.Inbounds {
		if in.Type != InboundReality || in.Disabled {
			continue
		}
		names := in.realityNames()
		if len(names) == 0 {
			continue
		}
		c := checkReality(ctx, in.Target, names[0], netip.Addr{})
		ok := c.MS > 0 && c.TLS13
		s.reality.mu.Lock()
		st := s.reality.state(in.listen())
		st.checked, st.ok, st.last = s.now(), ok, &c
		if ok {
			st.failed, st.err = 0, ""
		} else {
			st.failed++
			st.err = c.Reason
		}
		failed := st.failed
		s.reality.mu.Unlock()
		if ok {
			continue
		}
		s.log.Warn("a reality way's target did not answer as it should", "target", in.Target, "why", c.Reason, "in_a_row", failed)
		if !in.Watch || failed < realityFailLimit || len(in.Spares) == 0 {
			continue
		}
		s.moveReality(ctx, in)
	}
}

// moveReality moves way in to the first of its spares that is fit, if
// one is: its old target becomes the last spare, its old names are still
// let in, so that clients with links of before still come.
func (s *Server) moveReality(ctx context.Context, in Inbound) {
	listen := in.listen()
	for _, spare := range in.Spares {
		host, _, _ := net.SplitHostPort(spare)
		c := checkReality(ctx, spare, host, netip.Addr{})
		if !c.Fit {
			continue
		}
		_, err := s.change(func(f *File) error {
			i := slices.IndexFunc(f.Inbounds, func(w Inbound) bool { return w.Type == InboundReality && w.listen() == listen })
			if i < 0 {
				return errors.New("the way is gone")
			}
			w := &f.Inbounds[i]
			old, oldNames := w.Target, w.realityNames()
			w.Target = spare
			names := []string{host}
			for _, n := range oldNames {
				if !slices.Contains(names, n) && len(names) < 8 {
					names = append(names, n)
				}
			}
			w.ServerNames = names
			var spares []string
			for _, sp := range w.Spares {
				if sp != spare {
					spares = append(spares, sp)
				}
			}
			w.Spares = append(spares, old)
			return nil
		})
		s.reality.mu.Lock()
		st := s.reality.state(listen)
		mv := RealityMove{Time: s.now(), From: in.Target, To: spare}
		if err != nil {
			mv.To, mv.Error = "", err.Error()
		} else {
			st.failed, st.ok, st.err = 0, true, ""
		}
		st.moves = append(st.moves, mv)
		if len(st.moves) > 10 {
			st.moves = st.moves[len(st.moves)-10:]
		}
		s.reality.mu.Unlock()
		if err == nil {
			s.log.Warn("a reality way was moved to a spare target", "from", in.Target, "to", spare)
		}
		return
	}
	s.reality.mu.Lock()
	st := s.reality.state(listen)
	st.moves = append(st.moves, RealityMove{Time: s.now(), From: in.Target, Error: "no spare answered as it should"})
	if len(st.moves) > 10 {
		st.moves = st.moves[len(st.moves)-10:]
	}
	s.reality.mu.Unlock()
	s.log.Warn("a reality way's target is down and no spare answered as it should", "target", in.Target)
}

// checkSpares checks a reality way's spares and watch.
func (in Inbound) checkSpares() error {
	if in.Type != InboundReality {
		if len(in.Spares) > 0 || in.Watch {
			return errors.New("spares and watch are for reality")
		}
		return nil
	}
	if len(in.Spares) > MaxSpares {
		return fmt.Errorf("spares: at most %d", MaxSpares)
	}
	for _, sp := range in.Spares {
		n, err := normalTarget(sp)
		if err != nil || n != sp {
			return fmt.Errorf("spares: %q: a site as host:port, in lower case", sp)
		}
		if sp == in.Target {
			return errors.New("spares: the target itself is no spare")
		}
	}
	return nil
}
