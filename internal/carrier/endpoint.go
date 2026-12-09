// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Scheme is the transport a resolver is reached by.
type Scheme string

// Schemes for resolvers.
const (
	SchemeUDP   Scheme = "udp"   // DNS over UDP
	SchemeTCP   Scheme = "tcp"   // DNS over TCP (RFC 7766)
	SchemeTLS   Scheme = "tls"   // DNS over TLS (RFC 7858)
	SchemeHTTPS Scheme = "https" // DNS over HTTPS (RFC 8484)
)

// defaultPath is the path of a DNS over HTTPS resolver when none is given.
const defaultPath = "/dns-query"

// DefaultPort is the port a scheme uses when none is given, or 0 for an
// unknown scheme.
func (s Scheme) DefaultPort() uint16 {
	switch s {
	case SchemeUDP, SchemeTCP:
		return 53
	case SchemeTLS:
		return 853
	case SchemeHTTPS:
		return 443
	}
	return 0
}

// Endpoint is one resolver: how it is spoken to and where it is.
//
// An endpoint always carries the IP address to connect to. Novra never asks
// the system to look up a resolver's name: the answer could be forged, the
// question gives the user away, and on some platforms there is nobody to
// ask.
type Endpoint struct {
	Scheme Scheme
	// Addr is the address connected to.
	Addr netip.AddrPort
	// Host is what the resolver's certificate must be valid for (tls and
	// https) and the HTTP authority (https). Empty means the IP in Addr.
	Host string
	// Path is the HTTP path with any query (https only).
	Path string
}

// ErrBadResolver is returned for resolver addresses that cannot be used.
var ErrBadResolver = errors.New("carrier: invalid resolver")

// ParseResolver parses a resolver address:
//
//	192.0.2.1                           UDP, port 53
//	192.0.2.1:5353, udp://192.0.2.1     UDP
//	tcp://192.0.2.1                     TCP, port 53
//	tls://192.0.2.1                     DNS over TLS, port 853
//	tls://dns.example#192.0.2.1         the same, certificate for dns.example
//	https://192.0.2.1/dns-query         DNS over HTTPS, port 443
//	https://dns.example/dns-query#192.0.2.1
//
// A resolver given by name needs its IP address after "#".
func ParseResolver(s string) (Endpoint, error) {
	text := strings.TrimSpace(s)
	scheme, rest, ok := strings.Cut(text, "://")
	if !ok {
		scheme, rest = string(SchemeUDP), text
	}
	switch Scheme(scheme) {
	case SchemeUDP, SchemeTCP:
		ap, err := parseAddrPort(rest, Scheme(scheme).DefaultPort())
		if err != nil {
			return Endpoint{}, fmt.Errorf("%w: %q: want an IP address and optional port", ErrBadResolver, s)
		}
		return Endpoint{Scheme: Scheme(scheme), Addr: ap}, nil
	case SchemeTLS, SchemeHTTPS:
		e, err := parseURL(text)
		if err != nil {
			return Endpoint{}, fmt.Errorf("%w: %q: %v", ErrBadResolver, s, err)
		}
		return e, nil
	}
	return Endpoint{}, fmt.Errorf("%w: %q: unknown scheme %q (want udp, tcp, tls or https)", ErrBadResolver, s, scheme)
}

// parseAddrPort parses "IP" or "IP:port".
func parseAddrPort(s string, defaultPort uint16) (netip.AddrPort, error) {
	if ip, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), defaultPort), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, errors.New("port 0")
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

// parseURL parses a tls:// or https:// resolver.
func parseURL(text string) (Endpoint, error) {
	u, err := url.Parse(text)
	if err != nil {
		return Endpoint{}, errors.New("not a valid URL")
	}
	e := Endpoint{Scheme: Scheme(u.Scheme)}
	if u.User != nil || u.Hostname() == "" {
		return Endpoint{}, errors.New("want " + string(e.Scheme) + "://host[:port]")
	}

	port := e.Scheme.DefaultPort()
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return Endpoint{}, fmt.Errorf("bad port %q", p)
		}
		port = uint16(n)
	}

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	hostIP, hostErr := parseIP(host)
	if hostErr != nil && !validHostName(host) {
		return Endpoint{}, fmt.Errorf("%q is neither an IP address nor a host name", host)
	}
	switch {
	case u.Fragment != "":
		ip, err := parseIP(u.Fragment)
		if err != nil {
			return Endpoint{}, fmt.Errorf("%q after # is not an IP address", u.Fragment)
		}
		e.Addr = netip.AddrPortFrom(ip, port)
		if hostErr != nil {
			e.Host = host
		} else if hostIP != ip {
			e.Host = hostIP.String()
		}
	case hostErr == nil:
		e.Addr = netip.AddrPortFrom(hostIP, port)
	default:
		return Endpoint{}, fmt.Errorf("a resolver given by name needs its IP address: %s#IP", text)
	}

	switch e.Scheme {
	case SchemeTLS:
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return Endpoint{}, errors.New("a tls:// resolver has no path")
		}
	case SchemeHTTPS:
		e.Path = u.RequestURI()
		if u.Path == "" || u.Path == "/" {
			e.Path = defaultPath
			if u.RawQuery != "" {
				e.Path += "?" + u.RawQuery
			}
		}
		if strings.ContainsFunc(e.Path, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
			return Endpoint{}, errors.New("the path must be percent-encoded")
		}
	}
	return e, nil
}

// parseIP parses an IP address for a URL: no zone, and IPv4 in its own
// form.
func parseIP(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	if ip.Zone() != "" {
		return netip.Addr{}, errors.New("address with a zone")
	}
	return ip.Unmap(), nil
}

// validHostName reports whether s can be a host name in a certificate:
// letters, digits, hyphens and underscores in dot-separated labels.
// Internationalised names must be given in their ASCII form.
func validHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// authority is the host[:port] part of the endpoint's URL; the port is
// left out when it is the scheme's default.
func (e Endpoint) authority() string {
	host := e.Host
	if host == "" {
		host = e.Addr.Addr().String()
	}
	if e.Addr.Port() == e.Scheme.DefaultPort() {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(int(e.Addr.Port())))
}

// url is the endpoint as a URL, without the "#IP" part.
func (e Endpoint) url() string {
	return string(e.Scheme) + "://" + e.authority() + e.Path
}

// String returns the endpoint in a form ParseResolver reads back: a bare
// "IP:port" for UDP, a URL for everything else.
func (e Endpoint) String() string {
	switch e.Scheme {
	case SchemeUDP, "":
		return e.Addr.String()
	case SchemeTCP:
		return "tcp://" + e.Addr.String()
	}
	if e.Host == "" {
		return e.url()
	}
	return e.url() + "#" + e.Addr.Addr().String()
}

// serverName is the name the resolver's certificate is checked against.
func (e Endpoint) serverName() string {
	if e.Host != "" {
		return e.Host
	}
	return e.Addr.Addr().String()
}
