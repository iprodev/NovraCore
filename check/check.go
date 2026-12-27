// SPDX-License-Identifier: AGPL-3.0-or-later

// Package check tries each way of a Novra link from where it runs: whether
// the server answers over it, how long that takes, and whether the server
// reaches the internet over it. A panel uses it to tell, from outside a
// server, which of its ways are open, and why one is not.
package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/rtc"
	"github.com/iprodev/novracore/internal/transport"
)

// Way is what came of trying one way.
type Way struct {
	// Index is the way's place among the link's chains.
	Index int `json:"index"`
	// Kind is the way's session (tls, reality, cdn, xhttp, quic, webrtc,
	// ssh, dns), and Form, for ways over TLS, the form of the handshake.
	Kind string `json:"kind"`
	Form string `json:"form,omitempty"`
	// Stages is the chain, as the engine writes it.
	Stages string `json:"stages"`
	// Server is where it goes: an address and port, the name at a CDN,
	// or a DNS zone.
	Server string `json:"server,omitempty"`
	// OK is whether the server answered and let the user in; MS how
	// long that took.
	OK bool  `json:"ok"`
	MS int64 `json:"ms,omitempty"`
	// Out is whether the server reached the internet over it.
	Out bool `json:"out"`
	// Reason says, in a word, why not: timeout, refused, reset, closed,
	// tls, name, user (the server turned the user away), out (connected,
	// but the server reached nothing), other.
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Options say how ways are tried.
type Options struct {
	// Timeout bounds each way (20 s if 0).
	Timeout time.Duration
	// Out is where to reach through each way, to see that the server
	// reaches the internet (1.1.1.1:443 if empty; "-" for nowhere).
	Out string
	// At most this many ways at once (4 if 0).
	Parallel int
	// Skip, if set, leaves out the chains for which it says true.
	Skip func(index int, kind string) bool
}

// Link tries every way of a link that is on, at once (some at a time).
func Link(ctx context.Context, link string, o Options) ([]Way, error) {
	p, err := config.DecodeLink(link)
	if err != nil {
		return nil, err
	}
	if o.Timeout <= 0 {
		o.Timeout = 20 * time.Second
	}
	if o.Out == "" {
		o.Out = "1.1.1.1:443"
	}
	if o.Parallel <= 0 {
		o.Parallel = 4
	}
	reg := builtin.Registry()
	out := make([]Way, 0, len(p.Chains))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, o.Parallel)
	for i, c := range p.Chains {
		if c.Off || c.BeginsWithOwn() {
			continue // what is written for a network is for that network, and is not here
		}
		w := describe(i, c)
		if o.Skip != nil && o.Skip(i, w.Kind) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-slots }()
			try(ctx, reg, c, &w, o)
			mu.Lock()
			out = append(out, w)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// In the link's order.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Index < out[j-1].Index; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

func try(ctx context.Context, reg *transport.Registry, c config.Chain, w *Way, o Options) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	start := time.Now()
	ch, err := chain.Build(ctx, reg, transport.Env{}, c)
	if err != nil {
		w.Reason, w.Error = reasonOf(err), err.Error()
		return
	}
	defer ch.Close()
	w.OK, w.MS = true, max(1, time.Since(start).Milliseconds())
	if o.Out == "-" {
		return
	}
	dst, err := transport.ParseAddress(o.Out)
	if err != nil {
		return
	}
	d, err := ch.Dialer()
	if err != nil {
		w.Reason, w.Error = "out", err.Error()
		return
	}
	conn, err := d.DialStream(ctx, dst)
	if err != nil {
		w.Reason, w.Error = "out", err.Error()
		return
	}
	conn.Close()
	w.Out = true
}

// describe names a chain's way.
func describe(i int, c config.Chain) Way {
	w := Way{Index: i, Stages: c.Stages()}
	if c.Session == nil {
		w.Kind = c.Carrier.Type
		return w
	}
	w.Kind, w.Form = c.Session.Type, c.Session.Form()
	var opts struct {
		Server string `json:"server"`
		Host   string `json:"host"`
	}
	json.Unmarshal(c.Session.Options, &opts)
	switch {
	case w.Kind == "noise-kcp":
		w.Kind = "dns"
		var dns struct {
			Domain string `json:"domain"`
			Zone   string `json:"zone"`
		}
		if c.Wire != nil {
			json.Unmarshal(c.Wire.Options, &dns)
		}
		w.Server = dns.Domain + dns.Zone
	case opts.Host != "" && w.Kind == "cdn":
		w.Server = opts.Host
	case opts.Server != "":
		w.Server = opts.Server
	case opts.Host != "":
		w.Server = opts.Host
	}
	return w
}

// reasonOf says in a word why a way did not connect.
func reasonOf(err error) string {
	var refused *noise.RefusedError
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	switch {
	case errors.As(err, &refused):
		return "user"
	case errors.Is(err, context.DeadlineExceeded), isTimeout(err):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.As(err, &dnsErr):
		return "name"
	case errors.As(err, &certErr), errors.As(err, &unknown), errors.As(err, &hostErr), errors.Is(err, rtc.ErrNotTheServer), strings.Contains(err.Error(), "tls:"):
		return "tls"
	case errors.Is(err, net.ErrClosed), strings.Contains(err.Error(), "EOF"):
		return "closed"
	}
	return "other"
}

func isTimeout(err error) bool {
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}
