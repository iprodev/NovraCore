// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/httpproxy"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// proxyAsked is what the settings ask for of one of the two proxies; listen is empty for none.
type proxyAsked struct {
	listen, username, password string
	open                       bool
}

func socksAsked(s config.SOCKS5Settings) proxyAsked {
	if s.Listen == config.SOCKS5Off {
		return proxyAsked{}
	}
	return proxyAsked{s.Listen, s.Username, s.Password, s.Open}
}

func httpAsked(h config.HTTPSettings) proxyAsked {
	if !h.On() {
		return proxyAsked{}
	}
	return proxyAsked{h.Listen, h.Username, h.Password, h.Open}
}

// proxy is a proxy that listens, if ln is set.
type proxy struct {
	asked proxyAsked
	ln    net.Listener
	// stop ends it at once, with all that goes over it.
	stop context.CancelFunc
}

// close ends the proxy at once, so that its address is free, and what goes over it.
func (p *proxy) close() {
	if p.ln != nil {
		p.ln.Close()
		p.stop()
	}
	*p = proxy{}
}

// addr is where it listens; empty for none.
func (p *proxy) addr() string {
	if p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

// serve opens p as asked for, and has with serve what comes to it until the session, or p,
// ends.
func (p *proxy) serve(e *Engine, s *session, asked proxyAsked, what string, with func(context.Context, net.Listener) error) error {
	if asked.listen == "" {
		return nil
	}
	ln, err := net.Listen("tcp", asked.listen)
	if err != nil {
		return fmt.Errorf("the %s proxy cannot listen: %w", what, err)
	}
	ctx, cancel := context.WithCancel(s.ctx)
	*p = proxy{asked: asked, ln: ln, stop: cancel}
	from := ln
	if asked.open {
		from = openTo{ln, &e.self}
	}
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		defer cancel()
		if err := with(ctx, from); err != nil && ctx.Err() == nil {
			e.log.Error("the "+what+" proxy stopped", "err", err)
		}
	}()
	return nil
}

// serveSOCKS5 opens the session's SOCKS5 proxy, if one is asked for.
func (e *Engine) serveSOCKS5(s *session, asked proxyAsked) error {
	dial := e.proxyDialer(s)
	server := &socks5.Server{
		Dialer: dial, PacketDialer: dial, Datagrams: e.out.carriesDatagrams,
		Username: asked.username, Password: asked.password, ConnContext: e.forClient(asked),
		Logger: e.log.With("component", "socks5"), Unmet: e.unmet,
	}
	return s.socks.serve(e, s, asked, "SOCKS5", server.Serve)
}

// serveHTTP opens the session's HTTP proxy, if one is asked for.
func (e *Engine) serveHTTP(s *session, asked proxyAsked) error {
	server := &httpproxy.Server{
		Dialer: e.proxyDialer(s), Username: asked.username, Password: asked.password, ConnContext: e.forClient(asked),
		Logger: e.log.With("component", "http"), Unmet: e.unmet,
	}
	return s.http.serve(e, s, asked, "HTTP", server.Serve)
}

func (e *Engine) proxyDialer(s *session) *routed {
	return &routed{router: s.routes, tunnel: e.out, others: s.others, connected: s.held().ID, log: e.log.With("component", "router"), c: &e.routes}
}

// ApplyProxies has the proxies of the connection that is up, or coming up, be as settings have
// them: at once, and with nothing else disturbed. One that is as it was stays, with all that
// goes over it; of one that changes, what went over it ends. Without a connection there is
// nothing to do: the next one begins with the settings it is given.
func (e *Engine) ApplyProxies(ctx context.Context, settings config.Settings) error {
	if err := settings.Validate(); err != nil {
		return err
	}
	return e.send(ctx, command{proxies: &settings})
}

// changeProxies does that; it is the run loop's, and reports whether anything changed.
func (e *Engine) changeProxies(s *session, settings *config.Settings) (bool, error) {
	socks, http := socksAsked(settings.SOCKS5), httpAsked(settings.HTTP)
	if s.socks.asked == socks && s.http.asked == http {
		return false, nil
	}
	socksToo, httpToo := s.socks.asked != socks, s.http.asked != http
	// Both are closed before one is opened: the one may be to listen where the other did.
	if socksToo {
		s.socks.close()
	}
	if httpToo {
		s.http.close()
	}
	var errs []error
	if socksToo {
		errs = append(errs, e.serveSOCKS5(s, socks))
	}
	if httpToo {
		errs = append(errs, e.serveHTTP(s, http))
	}
	s.systemProxy = settings.SystemProxy
	if s.systemProxy && s.socks.ln == nil && s.http.ln == nil {
		s.systemProxy = false // neither could listen, which is said already
	}
	errs = append(errs, e.holdSystemProxy(s))
	return true, errors.Join(errs...)
}

// OwnAddress is an address of the device itself. Mobile is one on a mobile network, where
// whoever else the operator serves may reach it.
type OwnAddress struct {
	Addr   netip.Addr
	Mobile bool
}

// ownFor is for how long what was found of the device's own addresses holds.
const ownFor = time.Second

// selfAddresses are what the device's own addresses are.
type selfAddresses struct {
	ask func() []OwnAddress
	// loop is netip.Addr.IsLoopback, but for tests, which have no other addresses to come from.
	loop func(netip.Addr) bool

	mu     sync.Mutex
	at     time.Time
	mobile map[netip.Addr]bool // all of them: whether it is a mobile network's
}

func plain(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

func addrOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		return plain(t.AddrPort().Addr())
	}
	return netip.Addr{}
}

func (o *selfAddresses) now() map[netip.Addr]bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.mobile != nil && time.Since(o.at) < ownFor {
		return o.mobile
	}
	found := map[netip.Addr]bool{}
	if o.ask != nil {
		for _, a := range o.ask() {
			a.Addr = plain(a.Addr)
			found[a.Addr] = found[a.Addr] || a.Mobile
		}
	}
	if len(found) == 0 {
		// Whoever could say does not, or there is nobody to ask, as on a computer.
		all, _ := net.InterfaceAddrs()
		for _, a := range all {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				found[plain(p.Addr())] = false
			}
		}
	}
	o.mobile, o.at = found, time.Now()
	return found
}

// shared is the block that operators put many subscribers behind one address with (RFC 6598).
var shared = netip.MustParsePrefix("100.64.0.0/10")

// answers reports whether a proxy that asks for no password answers what comes to the address
// at of this device. Not on a mobile network, whose other subscribers may reach it there, nor at
// an address of the internet's, where anyone may: what is left are the devices around.
func (o *selfAddresses) answers(at netip.Addr) bool {
	if o.now()[at] {
		return false
	}
	return at.IsLoopback() || at.IsPrivate() && !shared.Contains(at) || at.IsLinkLocalUnicast()
}

// openTo is the listener of a proxy that asks for no password.
type openTo struct {
	net.Listener
	own *selfAddresses
}

func (l openTo) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil || l.own.answers(addrOf(conn.LocalAddr())) {
			return conn, err
		}
		if t, ok := conn.(*net.TCPConn); ok {
			t.SetLinger(0) // as where nothing listens, as far as it can be
		}
		conn.Close()
	}
}

type guestKey struct{}

// forClient gives what comes to a proxy the context it is dialled with. Where the proxy asks for
// no password, another device is a guest: it reaches through it all but this device itself.
func (e *Engine) forClient(asked proxyAsked) func(context.Context, net.Conn) context.Context {
	if !asked.open {
		return nil
	}
	return func(ctx context.Context, conn net.Conn) context.Context {
		return e.self.guest(ctx, addrOf(conn.RemoteAddr()), addrOf(conn.LocalAddr()))
	}
}

// guest is ctx for who came from the address from to the address at of this device.
func (o *selfAddresses) guest(ctx context.Context, from, at netip.Addr) context.Context {
	if _, self := o.now()[from]; self || o.loop(from) || from == at {
		return ctx // a program of this device's
	}
	off := func(a netip.Addr) bool {
		a = plain(a)
		_, self := o.now()[a]
		return self || a == at || a.IsLoopback() || a.IsUnspecified()
	}
	return sockmark.Shunning(context.WithValue(ctx, guestKey{}, off), off)
}

// errGuest is what a guest gets who asks for this device.
var errGuest = &transport.DialError{Code: transport.DialNotAllowed, Err: errors.New("another device does not reach this one through its proxy")}

// notForGuests returns errGuest where ctx is a guest's, and dst is this device as it is named
// there. What a name leads to is seen as it is connected to (sockmark.Shunning).
func notForGuests(ctx context.Context, dst transport.Address) error {
	off, _ := ctx.Value(guestKey{}).(func(netip.Addr) bool)
	if off == nil {
		return nil
	}
	if ip, ok := dst.IP(); ok {
		if off(ip) {
			return errGuest
		}
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(dst.Host(), "."))
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return errGuest
	}
	return nil
}
