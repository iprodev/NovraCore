// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/warp/places"
)

// Client talks to the registration API.
//
// It is served under more than one name, any of which a network may stop, or lead
// astray where it is looked up. So a call goes each way there is in turn: a way is
// begun apiAfter after the one before, or at once when that one failed, until a
// connection is made; and where that is not answered, the ways left are gone on
// with.
type Client struct {
	// BaseURL is the API's address where it is one alone: a stand-in's, or the
	// one a link names.
	BaseURL string
	// Routes, without a BaseURL, are where it is asked (places.Lists.API); none
	// for those that come with Novra.
	Routes []string
	// Names, if set, looks up its names, straight over the network.
	Names *names.Resolver
	// Dial, if set, makes the connections to the API, for example
	// through a tunnel when the API cannot be reached directly.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	// roots, in tests, are the authorities the API's certificate is
	// checked against in place of the system's, and port where Routes lead.
	roots *x509.CertPool
	port  string
}

var (
	// apiAfter is how long a way to the API is tried alone, and apiAnswers how
	// long an answer is waited for on it while there are others.
	apiAfter, apiAnswers = 2500 * time.Millisecond, 10 * time.Second
	// Through a tunnel, which may be slow, both are longer.
	apiAfterThrough, apiAnswersThrough = 20 * time.Second, time.Minute
)

const (
	// apiMost bounds a call, for want of another bound.
	apiMost = 2 * time.Minute
	// maxResponse bounds what is read of a response.
	maxResponse = 1 << 20
)

// apiWay is a way to the API.
type apiWay struct {
	base string // its address
	addr string // what is dialled
	name string // the name in the TLS handshake; "" for none
	// pieces is whether the ClientHello goes in pieces.
	pieces bool
}

// ways returns the ways there are, in the order they are tried in. Straight over
// the network the ClientHello goes in pieces first: where the API is filtered by
// the name it is asked by, as it was in Iran, that is what got through.
func (c *Client) ways() ([]apiWay, error) {
	var whole []apiWay
	if c.BaseURL != "" {
		u, err := url.Parse(strings.TrimSuffix(c.BaseURL, "/"))
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("warp: %q is no address of the API", c.BaseURL)
		}
		w := apiWay{base: u.String(), addr: u.Host}
		port := "80"
		if u.Scheme == "https" {
			w.name, port = u.Hostname(), "443"
		}
		if u.Port() == "" {
			w.addr = net.JoinHostPort(u.Hostname(), port)
		}
		whole = append(whole, w)
	} else {
		routes, port := c.Routes, c.port
		if len(routes) == 0 {
			routes = places.Initial().API
		}
		if port == "" {
			port = "443"
		}
		for _, s := range routes {
			r, err := places.ParseRoute(s)
			if err != nil {
				return nil, fmt.Errorf("warp: the API: %w", err)
			}
			at := r.Name
			if r.Addr.IsValid() {
				at = r.Addr.String()
			}
			whole = append(whole, apiWay{base: "https://" + r.Name, addr: net.JoinHostPort(at, port), name: r.Name})
		}
	}
	if c.Dial != nil {
		return whole, nil
	}
	var out []apiWay
	for _, w := range whole {
		if w.name != "" {
			w.pieces = true
			out = append(out, w)
		}
	}
	return append(out, whole...), nil
}

// connect makes a connection over w.
func (c *Client) connect(ctx context.Context, w apiWay) (net.Conn, error) {
	dial := func(ctx context.Context) (net.Conn, error) {
		if c.Dial != nil {
			return c.Dial(ctx, "tcp", w.addr)
		}
		return c.Names.Dial(ctx, sockmark.Dialer(), "tcp", w.addr)
	}
	if w.pieces {
		dial = tlsfrag.Dialer(dial, tlsfrag.Default)
	}
	conn, err := dial(ctx)
	if err != nil || w.name == "" {
		return conn, err
	}
	// The API is known to turn away TLS handshakes unlike its own client's;
	// TLS 1.2 is what has kept working for third-party clients.
	over := tls.Client(conn, &tls.Config{ServerName: w.name, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, RootCAs: c.roots})
	if err := over.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return over, nil
}

// reach makes a connection over the first of ways that takes one, and returns it,
// that way, and those that did not fail.
func (c *Client) reach(ctx context.Context, ways []apiWay) (net.Conn, apiWay, []apiWay, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type made struct {
		way  int
		conn net.Conn
		err  error
	}
	all := make(chan made, len(ways))
	next, running := 0, 0
	begin := func() {
		if next == len(ways) {
			return
		}
		i := next
		next++
		running++
		go func() {
			conn, err := c.connect(ctx, ways[i])
			all <- made{i, conn, err}
		}()
	}
	after := apiAfter
	if c.Dial != nil {
		after = apiAfterThrough
	}
	begin()
	more := time.NewTicker(after)
	defer more.Stop()
	var failed []int
	var errs []error
	for running > 0 {
		var m made
		select {
		case <-more.C:
			begin()
			continue
		case m = <-all:
			running--
		}
		if m.err != nil {
			failed, errs = append(failed, m.way), append(errs, m.err)
			if ctx.Err() == nil {
				begin()
				more.Reset(after)
			}
			continue
		}
		go func() {
			for ; running > 0; running-- {
				if late := <-all; late.conn != nil {
					late.conn.Close()
				}
			}
		}()
		var left []apiWay
		for i, w := range ways {
			if i != m.way && !slices.Contains(failed, i) {
				left = append(left, w)
			}
		}
		return m.conn, ways[m.way], left, nil
	}
	return nil, apiWay{}, nil, errors.Join(errs...)
}

// call makes one API request with a JSON body and decodes the JSON answer
// into out, if out is not nil.
func (c *Client) call(ctx context.Context, method, path, token string, body, out any) error {
	ctx, cancel := context.WithTimeout(bare{ctx}, apiMost)
	defer cancel()
	ways, err := c.ways()
	if err != nil {
		return err
	}
	var encoded []byte
	if body != nil {
		if encoded, err = json.Marshal(body); err != nil {
			return err
		}
	}
	var status int
	var answer []byte
	var errs []error
	for {
		conn, w, left, err := c.reach(ctx, ways)
		if err == nil {
			wait := apiMost
			if len(left) > 0 {
				wait = apiAnswers
				if c.Dial != nil {
					wait = apiAnswersThrough
				}
			}
			if status, answer, err = c.ask(ctx, conn, w, wait, method, path, token, encoded); err == nil {
				break
			}
		}
		errs, ways = append(errs, err), left
		if len(ways) == 0 || ctx.Err() != nil {
			return fmt.Errorf("warp: reaching the API: %w", errors.Join(errs...))
		}
	}
	if status < 200 || status > 299 {
		message, code := apiMessage(answer)
		return &apiError{status: status, code: code, message: message}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("warp: the API's answer is not what was expected: %w", err)
	}
	return nil
}

// bare is a context without what it carries: the steps and the counts in the one a
// chain is built with are of its way to WARP, not of a call to the API.
type bare struct{ context.Context }

func (bare) Value(any) any { return nil }

// ask makes the request on conn, made over w, and returns what is answered within
// wait. One connection for one call: the calls are few and far between, and the
// connection may be a stream of a tunnel.
func (c *Client) ask(ctx context.Context, conn net.Conn, w apiWay, wait time.Duration, method, path, token string, body []byte) (int, []byte, error) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var payload io.Reader
	if body != nil {
		payload = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, w.base+"/"+apiVersion+path, payload)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("CF-Client-Version", clientVersion)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	this := func(context.Context, string, string) (net.Conn, error) { return conn, nil }
	tr := &http.Transport{DialContext: this, DialTLSContext: this, DisableKeepAlives: true}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return 0, nil, fmt.Errorf("reading the answer: %w", err)
	}
	return resp.StatusCode, answer, nil
}
