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

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/phase"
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
// with. With Forms a way is one of them to one of its places, and but for the first
// the next is begun as soon as the one before gets no further (apiTry.stands).
type Client struct {
	// BaseURL is the API's address where it is one alone: a stand-in's, or the
	// one a link names.
	BaseURL string
	// Routes, without a BaseURL, are where it is asked (places.Lists.API); none
	// for those that come with Novra.
	Routes []string
	// Names, if set, looks up its names, straight over the network.
	Names *names.Resolver
	// Forms, if set, returns the forms the first message may go in straight over the
	// network, besides whole and in pieces.
	Forms func() places.Forms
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
	// apiMade is how long a way but the first is waited for to be connected at all,
	// before the next is begun beside it; and apiStill, for how long it gets no further
	// then, or four times as long as it took to connect.
	apiMade, apiStill = 1500 * time.Millisecond, time.Second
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
	// place is which of the API's places it goes to, and form how the ClientHello goes;
	// by is what makes TLS in a form that the client does not know itself.
	place int
	form  string
	by    *places.Form
}

// ways returns the ways there are, in the order they are tried in. Straight over
// the network the ClientHello goes in pieces first: where the API is filtered by
// the name it is asked by, as it was in Iran, that is what got through.
func (c *Client) ways() ([]apiWay, error) {
	var whole []apiWay
	byAddress := 1 // of whole, the first that is an address
	if c.BaseURL != "" {
		u, err := url.Parse(strings.TrimSuffix(c.BaseURL, "/"))
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("warp: %q is no address of the API", c.BaseURL)
		}
		w := apiWay{base: u.String(), addr: u.Host, form: hellos.Whole}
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
		byAddress = 0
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
			whole = append(whole, apiWay{base: "https://" + r.Name, addr: net.JoinHostPort(at, port), name: r.Name, place: len(whole), form: hellos.Whole})
			if !r.Addr.IsValid() && byAddress == len(whole)-1 {
				byAddress++
			}
		}
	}
	if c.Dial != nil {
		return whole, nil
	}
	in := func(form string, by *places.Form, at []apiWay) (out []apiWay) {
		for _, w := range at {
			if w.name != "" {
				w.form, w.by = form, by
				out = append(out, w)
			}
		}
		return out
	}
	if c.Forms == nil {
		return append(in(hellos.Pieces, nil, whole), whole...), nil
	}
	return c.inForms(whole, byAddress, in), nil
}

// inForms are the ways to the places that whole are the ways to, whole, in every form there is.
// Of the places the first byAddress are found by their names, and the others are
// addresses, for where those are looked up in vain. They go in this order: the form that got
// through last; in pieces and whole, to each name; the other forms, to the first of them; and
// the same of the addresses, and of the other names.
func (c *Client) inForms(whole []apiWay, byAddress int, in func(string, *places.Form, []apiWay) []apiWay) (out []apiWay) {
	forms := c.Forms()
	others := func(at []apiWay) (out []apiWay) {
		for i, f := range forms.List {
			out = append(out, in(f.Name, &forms.List[i], at)...)
		}
		return out
	}
	named, rest := whole[:byAddress], whole[byAddress:]
	if len(named) == 0 {
		named, rest = whole[:1], whole[1:]
	}
	out = slices.Concat(in(hellos.Pieces, nil, named), named, others(named[:1]), in(hellos.Pieces, nil, rest), rest, others(named[1:]), others(rest))
	if i := slices.IndexFunc(out, func(w apiWay) bool { return w.form == forms.First && (forms.FirstAt == "" || w.addr == forms.FirstAt) }); i > 0 {
		first := out[i]
		out = slices.Insert(slices.Delete(out, i, i+1), 0, first)
	}
	return out
}

// connect makes a connection over w.
func (c *Client) connect(ctx context.Context, w apiWay) (net.Conn, error) {
	if w.by != nil {
		return w.by.Dial(ctx, w.name, w.addr)
	}
	dial := func(ctx context.Context) (net.Conn, error) {
		if c.Dial != nil {
			return c.Dial(ctx, "tcp", w.addr)
		}
		return c.Names.Dial(ctx, sockmark.Dialer(), "tcp", w.addr)
	}
	if w.form == hellos.Pieces {
		dial = tlsfrag.Dialer(dial, tlsfrag.Default)
	}
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	phase.Mark(ctx, phase.Connect)
	if w.name == "" {
		return conn, nil
	}
	// The API is known to turn away TLS handshakes unlike its own client's;
	// TLS 1.2 is what has kept working for third-party clients.
	over := tls.Client(phase.Answering(ctx, conn), &tls.Config{ServerName: w.name, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, RootCAs: c.roots})
	if err := over.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return over, nil
}

// apiTry is a way that is tried.
type apiTry struct {
	apiWay
	steps *phase.Phases // once it was begun
}

// connected reports whether there is a connection, TLS on it or not.
func (t *apiTry) connected() bool { return t.steps.Done(phase.Connect) }

// stands reports whether the try gets no further, and the next is to begin beside it.
func (t *apiTry) stands() bool {
	if !t.connected() {
		return t.steps.Took() >= apiMade
	}
	return t.steps.Still() >= max(apiStill, 4*t.steps.At(phase.Connect))
}

// reach makes a connection over the first of ways that takes one, and returns it,
// that way, and those that did not fail.
func (c *Client) reach(ctx context.Context, ways []apiWay) (net.Conn, apiWay, []apiWay, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type made struct {
		*apiTry
		conn net.Conn
		err  error
	}
	tries := make([]*apiTry, len(ways))
	for i, w := range ways {
		tries[i] = &apiTry{apiWay: w}
	}
	all := make(chan made, len(ways))
	// gone are the places where nothing is, or another than the API. In another form a place
	// is asked only where there was a connection: it is the name that may be stopped.
	gone := map[int]bool{}
	begun := func(place int, is func(*apiTry) bool) bool {
		return slices.ContainsFunc(tries, func(t *apiTry) bool { return t.place == place && t.steps != nil && is(t) })
	}
	any := func(*apiTry) bool { return true }
	next := func() *apiTry {
		for _, t := range tries {
			if t.steps == nil && !gone[t.place] && (c.Forms == nil || !begun(t.place, any) || begun(t.place, (*apiTry).connected)) {
				return t
			}
		}
		return nil
	}
	after := apiAfter
	if c.Dial != nil {
		after = apiAfterThrough
	}
	running := 0
	var last *apiTry
	begin := func() {
		t := next()
		if t == nil {
			return
		}
		t.steps = phase.New()
		last = t
		running++
		go func() {
			conn, err := c.connect(phase.With(ctx, t.steps), t.apiWay)
			all <- made{t, conn, err}
		}()
	}
	begin()
	look := time.NewTicker(50 * time.Millisecond)
	defer look.Stop()
	var errs []error
	failed := map[*apiTry]bool{}
	for running > 0 {
		var m made
		select {
		case <-look.C:
			if alone := last == tries[0] || c.Forms == nil; alone && last.steps.Took() >= after || !alone && last.stands() {
				begin()
			}
			continue
		case m = <-all:
			running--
		}
		if m.err != nil {
			failed[m.apiTry], errs = true, append(errs, m.err)
			if ctx.Err() == nil {
				if c.Forms != nil && (!begun(m.place, (*apiTry).connected) || anotherServer(m.err)) {
					gone[m.place] = true
				}
				begin()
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
		for _, t := range tries {
			if t != m.apiTry && !failed[t] && !gone[t.place] {
				left = append(left, t.apiWay)
			}
		}
		return m.conn, m.apiWay, left, nil
	}
	return nil, apiWay{}, nil, logsum.Join(errs...)
}

// anotherServer reports whether err is of a server with a certificate of another's.
func anotherServer(err error) bool {
	var (
		name    x509.HostnameError
		unknown x509.UnknownAuthorityError
		invalid x509.CertificateInvalidError
	)
	return errors.As(err, &name) || errors.As(err, &unknown) || errors.As(err, &invalid)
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
				if c.Forms != nil {
					if went := c.Forms().Went; went != nil {
						went(w.form, w.addr)
					}
				}
				break
			}
			if w.by != nil && w.by.Stopped != nil && ctx.Err() == nil {
				w.by.Stopped(conn)
			}
		}
		errs, ways = append(errs, err), left
		if len(ways) == 0 || ctx.Err() != nil {
			return fmt.Errorf("warp: reaching the API: %w", logsum.Join(errs...))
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
