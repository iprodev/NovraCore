// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/http2"
)

// dnsMessageType is the media type of DNS messages (RFC 8484).
const dnsMessageType = "application/dns-message"

const (
	// pingAfter is how long an HTTP/2 connection may stay quiet before it
	// is checked with a ping, and pingTimeout how long the ping may take.
	pingAfter   = 10 * time.Second
	pingTimeout = 5 * time.Second
)

// errBadAnswer reports a response that does not answer the query sent.
var errBadAnswer = errors.New("carrier: resolver returned something else than the answer")

// errNoHTTP2 reports an HTTPS resolver that does not speak HTTP/2.
var errNoHTTP2 = errors.New("carrier: resolver does not speak HTTP/2")

// httpsClient speaks DNS over HTTPS (RFC 8484): every query is a POST over
// HTTP/2, which carries many queries on one connection.
type httpsClient struct {
	url       string
	transport *http2.Transport
	// own, if set, are its connections, made in a time of their own
	// (Options.DialWithin); nil, the transport makes them, each for the query
	// that asks for it, and gives it up with that.
	own *ownConns
}

func newHTTPSClient(e Endpoint, o Options) *httpsClient {
	dial := func(ctx context.Context) (net.Conn, error) {
		conn, protocol, err := o.dialTLS(ctx, e, nil)
		if err != nil {
			return nil, err
		}
		if protocol != "h2" {
			conn.Close()
			return nil, errNoHTTP2
		}
		return conn, nil
	}
	c := &httpsClient{
		url: e.url(),
		transport: &http2.Transport{
			// Connect to the endpoint's address whatever the URL names;
			// nothing is looked up and no proxy is used.
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				ctx, cancel := context.WithTimeout(ctx, dialTimeout)
				defer cancel()
				return dial(ctx)
			},
			DisableCompression: true,
			IdleConnTimeout:    idleTimeout,
			// A connection that went quiet is checked with a ping and
			// dropped if that goes unanswered: after a change of
			// network, old connections die without anyone saying so.
			ReadIdleTimeout: pingAfter,
			PingTimeout:     pingTimeout,
		},
	}
	if o.DialWithin > 0 {
		c.own = newOwnConns(o.DialWithin, func(ctx context.Context) (*http2.ClientConn, error) {
			conn, err := dial(ctx)
			if err != nil {
				return nil, err
			}
			h2, err := c.transport.NewClientConn(conn)
			if err != nil {
				conn.Close()
			}
			return h2, err
		})
	}
	return c
}

func (c *httpsClient) Exchange(ctx context.Context, query []byte) ([]byte, time.Duration, error) {
	if c.own == nil {
		return c.exchange(ctx, query, c.transport.RoundTrip)
	}
	// What waits for a connection, or for one to take what is written to it, may not
	// look at how long it has: whoever asks is told in time.
	type answer struct {
		msg  []byte
		took time.Duration
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		msg, took, err := c.exchange(ctx, query, c.own.roundTrip)
		done <- answer{msg, took, err}
	}()
	select {
	case a := <-done:
		return a.msg, a.took, a.err
	case <-ctx.Done():
		return nil, 0, contextError(ctx)
	}
}

// Prepare has the connection to the resolver be made now, in place of the one there is;
// without connections of its own (Options.DialWithin) it does nothing.
func (c *httpsClient) Prepare() {
	if c.own != nil {
		c.own.prepare()
	}
}

func (c *httpsClient) exchange(ctx context.Context, query []byte, roundTrip func(*http.Request) (*http.Response, error)) ([]byte, time.Duration, error) {
	q, err := parseQuestion(query)
	if err != nil {
		return nil, 0, fmt.Errorf("carrier: query: %w", err)
	}
	// RFC 8484 section 4.1: an ID of zero lets HTTP caches work.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(withID(query, 0)))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", dnsMessageType)
	req.Header.Set("Accept", dnsMessageType)
	req.Header.Set("User-Agent", "") // send none rather than Go's

	start := time.Now()
	resp, err := roundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, contextError(ctx)
		}
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("carrier: %s answered HTTP %d", c.url, resp.StatusCode)
	}
	msg, err := io.ReadAll(io.LimitReader(resp.Body, maxMessageSize+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, contextError(ctx)
		}
		return nil, 0, err
	}
	if len(msg) < 2 || len(msg) > maxMessageSize {
		return nil, 0, errBadAnswer
	}
	msg[0], msg[1] = byte(q.id>>8), byte(q.id)
	if !q.matches(msg) {
		return nil, 0, errBadAnswer
	}
	return msg, time.Since(start), nil
}

func (c *httpsClient) Close() error {
	if c.own != nil {
		c.own.close()
	}
	c.transport.CloseIdleConnections()
	return nil
}
