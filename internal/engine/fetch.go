// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

const (
	fetchTimeout = 30 * time.Second
	fetchMost    = 1 << 20
)

// Fetched is what a page gave: its body and its header.
type Fetched struct {
	Body   []byte
	Header http.Header
}

// ErrLarge is a page that gives more than is taken of it.
var ErrLarge = errors.New("the page is too large")

// mostKey is where a context has how many bytes are taken of a page at the most (atMost).
type mostKey struct{}

// atMost has a page fetched with ctx be n bytes long at the most, in the place of fetchMost.
func atMost(ctx context.Context, n int64) context.Context {
	return context.WithValue(ctx, mostKey{}, n)
}

// Fetch gets a page over HTTPS (or HTTP): through the tunnel while
// connected, where a censor sees nothing of it, and else, or where that
// fails, directly; but not where it failed for the page's certificate
// (notTaken). A URL whose fragment is pin=HEX trusts the one
// certificate whose SHA-256 that is, as a panel with a certificate of its
// own gives its customers' pages; any other is checked as browsers do.
func (e *Engine) Fetch(ctx context.Context, raw string) (Fetched, error) {
	return e.FetchAs(ctx, raw, "text/plain")
}

// FetchAs is Fetch asking for what accept names.
func (e *Engine) FetchAs(ctx context.Context, raw, accept string) (Fetched, error) {
	return e.FetchAsAgent(ctx, raw, accept, "")
}

// FetchAsAgent is FetchAs calling itself agent to the page ("" Novra).
func (e *Engine) FetchAsAgent(ctx context.Context, raw, accept, agent string) (Fetched, error) {
	return e.fetch(ctx, raw, accept, agent, func(ctx context.Context, u *url.URL, pin []byte) (Fetched, error) {
		var d net.Dialer
		return fetchWith(ctx, u.String(), accept, agent, &http.Transport{TLSClientConfig: pinnedTo(u.Hostname(), pin), DialContext: d.DialContext})
	})
}

// fetch gets a page through the tunnel, or else as directly says.
func (e *Engine) fetch(ctx context.Context, raw, accept, agent string, directly func(ctx context.Context, u *url.URL, pin []byte) (Fetched, error)) (Fetched, error) {
	u, pin, err := pageAddress(raw)
	if err != nil {
		return Fetched{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	if e != nil && e.Status().State == StateConnected {
		f, err := fetchWith(ctx, u.String(), accept, agent, &http.Transport{TLSClientConfig: pinnedTo(u.Hostname(), pin), DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			dst, err := transport.ParseAddress(address)
			if err != nil {
				return nil, err
			}
			return e.out.DialStream(ctx, dst)
		}})
		if err == nil || ctx.Err() != nil || errors.Is(err, ErrLarge) || notTaken(err) {
			return f, err
		}
		e.log.Debug("a page could not be fetched through the tunnel: fetching it directly", "err", err)
	}
	return directly(ctx, u, pin)
}

// notTaken reports whether err is that a page's certificate was not taken. It shows the same
// one directly: to ask for it there would only show the network where the page is.
func notTaken(err error) bool {
	var refused *tls.CertificateVerificationError
	return errors.As(err, &refused)
}

// FetchDirect is FetchAs with no engine: directly.
func FetchDirect(ctx context.Context, raw, accept string) (Fetched, error) {
	return FetchDirectAgent(ctx, raw, accept, "")
}

// FetchDirectAgent is FetchAsAgent with no engine: directly.
func FetchDirectAgent(ctx context.Context, raw, accept, agent string) (Fetched, error) {
	var e *Engine
	return e.FetchAsAgent(ctx, raw, accept, agent)
}

// pageAddress reads a page's address, and the pin in its fragment.
func pageAddress(raw string) (*url.URL, []byte, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, nil, fmt.Errorf("engine: %q is not a page's address", raw)
	}
	var pin []byte
	if p, ok := strings.CutPrefix(u.Fragment, "pin="); ok {
		if pin, err = hex.DecodeString(strings.ReplaceAll(p, ":", "")); err != nil || len(pin) != sha256.Size {
			return nil, nil, errors.New("engine: the address's pin is not a SHA-256")
		}
	}
	u.Fragment = ""
	return u, pin, nil
}

// pinnedTo is the TLS of a page at host: whose certificate browsers take, or, with
// a pin, is the one that is the hash of.
func pinnedTo(host string, pin []byte) *tls.Config {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin != nil {
		tlsConfig.InsecureSkipVerify = true // checked below instead
		tlsConfig.VerifyPeerCertificate = func(raws [][]byte, _ [][]*x509.Certificate) error {
			if len(raws) == 0 {
				return errors.New("no certificate")
			}
			sum := sha256.Sum256(raws[0])
			if subtle.ConstantTimeCompare(sum[:], pin) == 1 {
				return nil
			}
			// Not the one pinned: a certificate browsers take will do
			// too, as when a panel with one of its own gets one from
			// Let's Encrypt.
			certs := make([]*x509.Certificate, 0, len(raws))
			for _, r := range raws {
				c, err := x509.ParseCertificate(r)
				if err != nil {
					return err
				}
				certs = append(certs, c)
			}
			inter := x509.NewCertPool()
			for _, c := range certs[1:] {
				inter.AddCert(c)
			}
			if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter}); err != nil {
				return &tls.CertificateVerificationError{UnverifiedCertificates: certs, Err: errors.New("it is not the one pinned, and no one vouches for it")}
			}
			return nil
		}
	}
	return tlsConfig
}

// pageStatusError is a page that answered, and not with what was asked for.
type pageStatusError struct{ status string }

func (e *pageStatusError) Error() string { return "the page answered " + e.status }

// fetchWith gets a page over tr, over HTTP/1.1.
func fetchWith(ctx context.Context, raw, accept, agent string, tr *http.Transport) (Fetched, error) {
	if agent == "" {
		agent = "Novra"
	}
	tr.TLSHandshakeTimeout = 15 * time.Second
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return Fetched{}, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", agent)
	resp, err := client.Do(req)
	if err != nil {
		return Fetched{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Fetched{}, &pageStatusError{resp.Status}
	}
	most, ok := ctx.Value(mostKey{}).(int64)
	if !ok {
		most = fetchMost
	}
	if resp.ContentLength > most {
		return Fetched{}, ErrLarge
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, most+1))
	if err != nil {
		return Fetched{}, err
	}
	if int64(len(body)) > most {
		return Fetched{}, ErrLarge
	}
	return Fetched{Body: body, Header: resp.Header}, nil
}
