// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/noise"
	novrasession "github.com/iprodev/novracore/internal/session"
)

// errCarriesNothing is a chain that came up and carried nothing.
var errCarriesNothing = errors.New("carries nothing")

// reportTimeout bounds telling the server how the ways did.
const reportTimeout = 30 * time.Second

// quicObfs is what a QUIC way whose packets are scrambled is called in the
// reports: apart from one that is not, to be compared with scrambled TCP.
const quicObfs = "quic-obfs"

// wayOf names a chain to a Novra server as its server names its ways in
// (a QUIC way scrambled: quicObfs): its kind, the form of its TLS, and the
// port it reaches.
func wayOf(c config.Chain) (way, form string, port int, ok bool) {
	if c.Session == nil || c.Exit.Type != exit.RelayName {
		return "", "", 0, false
	}
	switch c.Session.Type {
	case novrasession.TLSName, novrasession.RealityName, novrasession.XHTTPName, novrasession.CDNName, novrasession.QUICName, novrasession.WebRTCName, novrasession.SSHName, novrasession.ScrambledName:
		way = c.Session.Type
	case novrasession.NoiseKCPName:
		way = "dns"
	default:
		return "", "", 0, false
	}
	var o struct {
		Server string `json:"server"`
		Obfs   string `json:"obfs"`
	}
	if json.Unmarshal(c.Session.Options, &o) == nil {
		if _, p, err := net.SplitHostPort(o.Server); err == nil {
			if ap, err := netip.ParseAddrPort("0.0.0.0:" + p); err == nil {
				port = int(ap.Port())
			}
		}
		if way == novrasession.QUICName && o.Obfs != "" {
			way = quicObfs
		}
	}
	return way, c.Session.Form(), port, true
}

var operatorCode = regexp.MustCompile(`^[0-9]{3}-[0-9]{2,3}$`)

// operatorOf is the mobile network of a network's name, "mobile 432-11";
// "" for any other.
func operatorOf(network string) string {
	code, ok := strings.CutPrefix(network, "mobile ")
	if !ok || !operatorCode.MatchString(code) {
		return ""
	}
	return code
}

// why says in a word why a chain did not connect, and nothing of where it
// was going.
func why(err error) string {
	var (
		refused *noise.RefusedError
		netErr  net.Error
		dnsErr  *net.DNSError
		certErr *tls.CertificateVerificationError
		alert   tls.AlertError
	)
	switch {
	case errors.As(err, &refused):
		return "account"
	case errors.Is(err, errGivenUp):
		return "given_up"
	case errors.Is(err, errCarriesNothing):
		return "no_traffic"
	case errors.Is(err, carrier.ErrECHRejected):
		return "ech_rejected"
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &certErr), errors.As(err, &alert):
		return "tls"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), carrier.NotTLS(err):
		return "reset" // or another answered in the server's place, which comes to the same
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	}
	text := err.Error()
	switch {
	case strings.Contains(text, "timeout"), strings.Contains(text, "timed out"):
		return "timeout"
	case strings.Contains(text, "connection refused"):
		return "refused"
	case strings.Contains(text, "connection reset"), strings.Contains(text, "EOF"):
		return "reset"
	case strings.Contains(text, "tls"), strings.Contains(text, "certificate"):
		return "tls"
	}
	return "other"
}
