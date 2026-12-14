// SPDX-License-Identifier: AGPL-3.0-or-later

// Package hostweb makes HTTP requests with a web stack of the host's own,
// a browser's: Chrome's network stack (Cronet) in the Android app. What
// goes on the wire is then the browser's in every byte, its TLS handshake,
// its HTTP/2 and its headers, not an imitation of them. The host starts
// each request and tells what comes back; a Bridge turns that into
// http.RoundTrippers for the engine's stages.
package hostweb

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"strings"
	"sync"
)

// Host is the host's web stack.
type Host interface {
	// Request starts a request, named id in what follows: method, the
	// whole url, its headers as lines "Name: value", and its body (empty
	// for none). Address, if not empty, is where to connect (an IP
	// address and port) instead of where the url's name resolves to; the
	// name is still the one the certificate is checked for. It must not
	// block: the answer comes to the Bridge, through Response, Data and
	// End. HTTP3 asks for HTTP/3 where UDP gets through, as a browser
	// goes to a site that offers it.
	Request(id int64, method, url, address, headers string, body []byte, http3 bool) error
	// Cancel stops a request that has not ended.
	Cancel(id int64)
}

// Bridge is a Host's requests, as http.RoundTrippers.
type Bridge struct {
	host    Host
	mu      sync.Mutex
	next    int64
	pending map[int64]*call
}

// New returns a Bridge for host.
func New(host Host) *Bridge {
	return &Bridge{host: host, pending: map[int64]*call{}}
}

// call is one request: its answer, then its body as it comes.
type call struct {
	b      *Bridge
	id     int64
	answer chan *http.Response
	data   chan []byte
	done   chan struct{} // closed when it ends
	once   sync.Once
	err    error // why it ended, nil for its end
	left   []byte
}

// For returns a RoundTripper whose requests connect to address (host:port;
// "" for the name's own), over HTTP/3 where http3 asks for it and UDP
// gets through.
func (b *Bridge) For(address string, http3 bool) http.RoundTripper {
	return roundTripper{b: b, address: address, http3: http3}
}

type roundTripper struct {
	b       *Bridge
	address string
	http3   bool
}

func (rt roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	var headers strings.Builder
	for name, values := range req.Header {
		for _, v := range values {
			fmt.Fprintf(&headers, "%s: %s\n", name, v)
		}
	}
	b := rt.b
	c := &call{b: b, answer: make(chan *http.Response, 1), data: make(chan []byte), done: make(chan struct{})}
	b.mu.Lock()
	b.next++
	c.id = b.next
	b.pending[c.id] = c
	b.mu.Unlock()
	if err := b.host.Request(c.id, req.Method, req.URL.String(), rt.address, headers.String(), body, rt.http3); err != nil {
		c.end(err)
		return nil, fmt.Errorf("hostweb: %w", err)
	}
	ctx := req.Context()
	select {
	case resp := <-c.answer:
		resp.Request = req
		// The request's context ends the body too.
		stop := context.AfterFunc(ctx, func() { c.cancel(ctx.Err()) })
		resp.Body = &stream{c: c, stop: stop}
		return resp, nil
	case <-c.done:
		return nil, fmt.Errorf("hostweb: %w", c.err)
	case <-ctx.Done():
		c.cancel(ctx.Err())
		return nil, ctx.Err()
	}
}

func (b *Bridge) take(id int64) *call {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pending[id]
}

// Response tells the answer to request id: its status and its headers,
// lines "Name: value".
func (b *Bridge) Response(id int64, status int, headers string) {
	c := b.take(id)
	if c == nil {
		return
	}
	h, _ := textproto.NewReader(bufio.NewReader(strings.NewReader(strings.TrimRight(headers, "\n") + "\n\n"))).ReadMIMEHeader()
	resp := &http.Response{
		Status: fmt.Sprintf("%d %s", status, http.StatusText(status)), StatusCode: status,
		Proto: "HTTP/2.0", ProtoMajor: 2, Header: http.Header(h), ContentLength: -1,
	}
	select {
	case c.answer <- resp:
	default:
	}
}

// Data gives what came of request id's body. It returns once it is taken,
// or the request is gone: the host reads on only then, so a body is read
// as fast as it is used.
func (b *Bridge) Data(id int64, data []byte) {
	c := b.take(id)
	if c == nil || len(data) == 0 {
		return
	}
	select {
	case c.data <- data:
	case <-c.done:
	}
}

// End tells that request id ended: whole, if failure is empty.
func (b *Bridge) End(id int64, failure string) {
	c := b.take(id)
	if c == nil {
		return
	}
	var err error
	if failure != "" {
		err = errors.New(failure)
	}
	c.end(err)
}

// end forgets the request, and says why to whoever waits on it.
func (c *call) end(err error) {
	c.once.Do(func() {
		c.err = err
		c.b.mu.Lock()
		delete(c.b.pending, c.id)
		c.b.mu.Unlock()
		close(c.done)
	})
}

// cancel ends a request the engine no longer wants.
func (c *call) cancel(err error) {
	select {
	case <-c.done:
		return
	default:
	}
	c.end(err)
	c.b.host.Cancel(c.id)
}

// stream is a request's body as it comes.
type stream struct {
	c    *call
	stop func() bool
}

func (r *stream) Read(p []byte) (int, error) {
	c := r.c
	if len(c.left) == 0 {
		select {
		case d := <-c.data:
			c.left = d
		case <-c.done:
			// What was given before the end is taken first.
			select {
			case d := <-c.data:
				c.left = d
			default:
				if c.err != nil {
					return 0, c.err
				}
				return 0, io.EOF
			}
		}
	}
	n := copy(p, c.left)
	c.left = c.left[n:]
	return n, nil
}

func (r *stream) Close() error {
	r.stop()
	r.c.cancel(errors.New("hostweb: the body was closed"))
	return nil
}
