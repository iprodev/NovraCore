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
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	novrasession "github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/version"
)

// errCarriesNothing is a chain that came up and carried nothing.
var errCarriesNothing = errors.New("carries nothing")

// reportTimeout bounds telling the server how the ways did.
const reportTimeout = 30 * time.Second

// tried is what was tried while connecting, as it ended.
type tried struct {
	mu   sync.Mutex
	list []attempt
}

// attempt is one chain tried: which, how long it took, and how it ended.
type attempt struct {
	index  int
	took   time.Duration
	err    error
	phases map[string]int
}

func (t *tried) add(a attempt) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.list = append(t.list, a)
}

// report is what the server of the chain that won is told: how its ways
// did, of what was tried. Nil when the chain is not one of a Novra
// server's.
func (t *tried) report(chains []config.Chain, won int, network string) *relay.Report {
	if won < 0 || won >= len(chains) {
		return nil
	}
	peer := chains[won].Peer()
	if _, _, _, ok := wayOf(chains[won]); !ok || peer == "" {
		return nil
	}
	r := &relay.Report{Engine: version.Version, OS: runtime.GOOS, Operator: operatorOf(network)}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, a := range t.list {
		if a.index < 0 || a.index >= len(chains) || chains[a.index].Peer() != peer {
			continue
		}
		way, form, port, ok := wayOf(chains[a.index])
		if !ok {
			continue
		}
		try := relay.Try{Way: way, Form: form, Port: port, Phases: a.phases}
		if a.err == nil {
			try.OK, try.MS = true, int(a.took.Milliseconds())
		} else {
			try.Why = why(a.err)
		}
		r.Tries = append(r.Tries, try)
	}
	if len(r.Tries) == 0 {
		return nil
	}
	return r
}

// wayOf names a chain to a Novra server as its server names its ways in:
// its kind, the form of its TLS, and the port it reaches.
func wayOf(c config.Chain) (way, form string, port int, ok bool) {
	if c.Session == nil || c.Exit.Type != exit.RelayName {
		return "", "", 0, false
	}
	switch c.Session.Type {
	case novrasession.TLSName, novrasession.RealityName, novrasession.XHTTPName, novrasession.CDNName, novrasession.QUICName, novrasession.WebRTCName, novrasession.SSHName:
		way = c.Session.Type
	case novrasession.NoiseKCPName:
		way = "dns"
	default:
		return "", "", 0, false
	}
	var o struct {
		Server string `json:"server"`
	}
	if json.Unmarshal(c.Session.Options, &o) == nil && o.Server != "" {
		if _, p, err := net.SplitHostPort(o.Server); err == nil {
			if ap, err := netip.ParseAddrPort("0.0.0.0:" + p); err == nil {
				port = int(ap.Port())
			}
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
		header  tls.RecordHeaderError
	)
	switch {
	case errors.As(err, &refused):
		return "account"
	case errors.Is(err, errCarriesNothing):
		return "no_traffic"
	case errors.Is(err, carrier.ErrECHRejected):
		return "ech_rejected"
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.As(err, &certErr), errors.As(err, &alert), errors.As(err, &header):
		return "tls"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "reset"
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

// reporter is a stage that can tell its server how the ways did: the
// relay exit.
type reporter interface {
	Report(context.Context, relay.Report) error
}

// sendReport tells the server of ch how its ways did, once. A server that
// does not keep reports is told nothing more.
func (e *Engine) sendReport(ctx context.Context, ch *chain.Chain, r *relay.Report) {
	for _, st := range ch.Stages() {
		rp, ok := st.(reporter)
		if !ok {
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, reportTimeout)
		defer cancel()
		if err := rp.Report(ctx, *r); err != nil && ctx.Err() == nil {
			e.log.Debug("how the ways did could not be told to the server", "err", err)
		}
		return
	}
}
