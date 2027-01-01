// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/transport"
)

// Site is a web site, a subscription's page for one, that is reached as the ways
// through a CDN are: its ClientHello in one of their forms, at one of several
// addresses.
type Site struct {
	// Host is its name, asked for and checked.
	Host string
	// At are where it may be reached, in the order they are tried in, a while
	// apart (reachCDN), or, Together, all at once.
	At       []transport.Address
	Together bool
	// Form is how the ClientHello goes: one of hellos.Forms but the one with the
	// name encrypted, for which a site's own configuration would be needed.
	Form string
	// Fingerprint is the browser whose handshake is imitated. Before13, in its place: Go's
	// own, of TLS 1.2 and of no protocol, which is what WARP's registration API takes.
	Fingerprint carrier.Fingerprint
	Before13    bool
	// Ways is how the ways through a CDN go on the network.
	Ways func() transport.CDNWays
	// Below makes the connections, straight over the network.
	Below  transport.StreamDialer
	Logger *slog.Logger
	// Roots are the authorities trusted; the system's if nil.
	Roots *x509.CertPool
}

// Dial makes TLS to the site, for HTTP/1.1, over the first address that answers; what a
// decoy showed there is learned (helloTLS.behind). Of a connection on which a decoy
// showed a name (ShownOn) no more is waited for than for a while: it has a
// deadline.
func (s Site) Dial(ctx context.Context) (net.Conn, error) {
	if len(s.At) == 0 {
		return nil, errors.New("session: no address to reach the site at")
	}
	h := helloTLS{
		way: "page", below: s.Below, host: s.Host, tls: carrier.Options{Fingerprint: s.Fingerprint, Roots: s.Roots}, ways: s.Ways,
		logger: s.Logger.With("component", "page"),
	}
	protocols := []string{"http/1.1"}
	if s.Before13 {
		h.way, h.logger = "warp", s.Logger.With("component", "warp")
		h.tls.Fingerprint, h.tls.Before13, protocols = carrier.FingerprintGo, true, []string{}
	}
	switch s.Form {
	case hellos.Pieces:
		h.fragment = &tlsfrag.Default
	case hellos.Tiny:
		h.fragment = &tlsfrag.Tiny
	default:
		if hellos.Hides(s.Form) {
			h.hello = s.Form
		}
	}
	places := cdnPlaces{host: s.Host, list: s.At, together: s.Together, own: s.Ways}
	conn, at, err := reachCDN(ctx, places, h.logger, func(ctx context.Context, at transport.Address) (net.Conn, error) {
		conn, _, err := h.handshake(ctx, at, protocols)
		return conn, err
	}, func(c net.Conn) { c.Close() })
	if err != nil {
		return nil, err
	}
	at.answered()
	if _, until := shownOn(conn); !until.IsZero() {
		conn.SetDeadline(until)
	}
	return conn, nil
}

// ShownOn is the name a decoy showed on conn, which a Site made; "" for none.
func ShownOn(conn net.Conn) string {
	name, _ := shownOn(conn)
	return name
}

// Stopped reports whether err is of a connection that was cut, that another than
// its server answered on, or on which nothing came in time: as where the network
// stops it.
func Stopped(err error) bool { return stopped(err) }
