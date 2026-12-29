// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/short"
	"github.com/iprodev/novracore/internal/sockmark"
)

// What a short connection inside a WebSocket is made with goes in the request that opens
// that (noise.Early): the session's first message, sealed for the server, with what the
// connection is, its hello, behind the device's name. The server has its answer in the
// response, and its welcome behind it. So two of five round trips are left out, and the
// first of what the session carries comes right behind the response.
//
// They go in a cookie each, as a browser's do. A request may be sent again, by whoever sees
// it whole, as the CDN does: what came so is one more connection of a way there is, and of
// each number one; it begins none. Where it is not taken, for the way is no more, or the
// server is one of before again, the response has none, and the connection is gone on with as
// any other: its client says the same inside it.

// earlyCookie is the cookie's name, in the request and in the response.
const earlyCookie = "sid"

// earlyMost is the longest cookie that is read.
const earlyMost = 512

var earlyText = base64.RawURLEncoding

// ServerOfBefore, set, has a server take nothing with the request (noise.Early), nor say
// when what came did (noise.Times), nor seal with AES (noise.AES), as one of before: for
// tests, the server's too.
var ServerOfBefore atomic.Bool

// shortDial is one short connection of a way, as it is made: number and share are known
// before (asShort).
type shortDial struct {
	hello short.Hello
	at    time.Time     // when it was begun
	steps *phase.Phases // and how far it got since
	// early: the server takes the hello with the request that opens the connection; and
	// unheard, that this was opened, and it did not, nor went on as any other.
	early   bool
	unheard atomic.Bool
	// small: it begins with a smaller hello (carrier.Options.Small).
	small bool
	// begun is how many connections over TCP were begun for it; asked, how many packets had
	// gone through as the request that opens it went, 0 where that is not known.
	begun, asked atomic.Int32
}

// connected is when TCP was made of it, and its hello went.
func (d *shortDial) connected() time.Time { return d.at.Add(d.steps.At(phase.Connect)) }

// unanswered is for how long its hello has had no answer; 0, it has, or did not go yet.
func (d *shortDial) unanswered(now time.Time) time.Duration {
	if !d.steps.Done(phase.Connect) || d.steps.Done(phase.Answer) {
		return 0
	}
	return now.Sub(d.connected())
}

type shortKey struct{}

// asShort is ctx for making d in: from a port of the device's that none of the others had
// lately.
func asShort(ctx context.Context, d *shortDial) context.Context {
	return sockmark.InTurn(context.WithValue(ctx, shortKey{}, d))
}

// shortOf is the short connection that is made in ctx; nil, it is none.
func shortOf(ctx context.Context) *shortDial {
	d, _ := ctx.Value(shortKey{}).(*shortDial)
	return d
}

// What goes with a first message is a short connection's hello, of that size.
var _ = [1]struct{}{}[noise.MoreSize-short.HelloSize]

// begin begins the client's handshake with what d is in its first message; nil, that is not
// for it.
func (k keys) begin(d *shortDial) *noise.Begun {
	if d == nil || !d.early || k.user == nil {
		return nil
	}
	b, err := noise.Begin(k.server, k.user, offers, deviceName(), d.hello.Append(nil))
	if err != nil {
		return nil // it says so inside
	}
	return b
}

// behind is a stream of which something was read already.
type behind struct {
	io.ReadWriteCloser
	first []byte
}

func (b *behind) Read(p []byte) (int, error) {
	if len(b.first) > 0 {
		n := copy(p, b.first)
		b.first = b.first[n:]
		return n, nil
	}
	return b.ReadWriteCloser.Read(p)
}

// headed is a connection that keeps the head of the response that comes on it first.
type headed struct {
	net.Conn
	head []byte
	over bool
	// asked is called as the response is waited for.
	asked func()
}

func (h *headed) Read(b []byte) (int, error) {
	if h.asked != nil {
		h.asked()
		h.asked = nil
	}
	n, err := h.Conn.Read(b)
	if !h.over && n > 0 {
		h.head = append(h.head, b[:n]...)
		if i := bytes.Index(h.head, []byte("\r\n\r\n")); i >= 0 {
			h.head, h.over = h.head[:i+4], true
		} else if len(h.head) > 1<<16 {
			h.head, h.over = nil, true
		}
	}
	return n, err
}

// response is what came: its status, 0 where there was none, and what its cookie has, nil
// where that is not the server's answer.
func (h *headed) response() (status int, answer []byte) {
	if !h.over {
		return 0, nil
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(h.head)), nil)
	h.head = nil
	if err != nil {
		return 0, nil
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == earlyCookie {
			if b, err := earlyText.DecodeString(c.Value); err == nil && len(b) > 0 {
				return resp.StatusCode, b
			}
		}
	}
	return resp.StatusCode, nil
}

// statusError is a request of a way's that was answered with another status than it was to
// be.
type statusError struct {
	status int
	error
}

func (e *statusError) Unwrap() error { return e.error }

// refusesName reports whether err is that a CDN's address does not pass on what comes for
// the server's name: another of its customers' alone, it may be.
func refusesName(err error) bool {
	var s *statusError
	return errors.As(err, &s) && s.status == http.StatusForbidden
}

// Early is a short connection whose client said what it is with the request that opens it.
type Early struct {
	// Answer is what the response has for it: a cookie.
	Answer *http.Cookie

	sec   *Secured
	st    *short.Stream
	hello short.Hello
	over  *opening
}

// TakeEarly takes a short connection by what came with r, the request that is to open it,
// from a client at the address from: nil, nothing did, or it is not taken, and the
// connection is gone on with as any other.
func TakeEarly(r *http.Request, cfg ServerConfig, from string) *Early {
	if cfg.Sessions == nil || ServerOfBefore.Load() || !ServerShorts {
		return nil
	}
	c, err := r.Cookie(earlyCookie)
	if err != nil || len(c.Value) > earlyMost {
		return nil
	}
	first, err := earlyText.DecodeString(c.Value)
	if err != nil {
		return nil
	}
	over := &opening{in: first}
	sec, more, err := handshake(over, cfg, from)
	if err != nil {
		return nil // whoever it is, is told so inside
	}
	h, err := short.ReadHello(more)
	if err != nil || !sec.shorts {
		sec.Close()
		return nil
	}
	var name sessionName
	copy(name.user[:], sec.user)
	name.id = h.ID
	cfg.Sessions.mu.Lock()
	st := cfg.Sessions.shorts[name]
	cfg.Sessions.mu.Unlock()
	if st == nil || !st.Reserve(h.N) {
		sec.Close()
		return nil
	}
	// The way runs under the pass of the first of its connections.
	sec.release()
	sec.conn.Write(short.AppendWelcome(nil, short.WelcomeAdded, sec.mostSaid(cfg)))
	return &Early{sec: sec, st: st, hello: h, over: over,
		Answer: &http.Cookie{Name: earlyCookie, Value: earlyText.EncodeToString(over.said()), Path: "/", HttpOnly: true, Secure: true}}
}

// Run has the connection carry its way over rw, which is open now, until it ends.
func (e *Early) Run(ctx context.Context, rw io.ReadWriteCloser, cfg ServerConfig) {
	e.over.opened(rw)
	defer e.sec.Close()
	seat, ok := cfg.Sessions.seats.take(ctx, e.sec.dev, cfg.name(), cfg.deviceConns, cfg.logger())
	if !ok {
		return
	}
	defer seat.leave()
	c, err := e.st.Add(e.sec.conn, e.hello, nil)
	if err != nil {
		return
	}
	seat.carries(c)
	<-c.Done()
}

// opening is the stream of a connection that is not open yet: what is read is what came with
// the request, and what is written waits for the response.
type opening struct {
	mu      sync.Mutex
	in, out []byte
	rw      io.ReadWriteCloser
}

func (o *opening) Read(p []byte) (int, error) {
	o.mu.Lock()
	if len(o.in) > 0 || o.rw == nil {
		defer o.mu.Unlock()
		if len(o.in) == 0 {
			return 0, io.EOF
		}
		n := copy(p, o.in)
		o.in = o.in[n:]
		return n, nil
	}
	rw := o.rw
	o.mu.Unlock()
	return rw.Read(p)
}

func (o *opening) Write(p []byte) (int, error) {
	o.mu.Lock()
	if o.rw == nil {
		defer o.mu.Unlock()
		o.out = append(o.out, p...)
		return len(p), nil
	}
	rw := o.rw
	o.mu.Unlock()
	return rw.Write(p)
}

func (o *opening) Close() error {
	o.mu.Lock()
	rw := o.rw
	o.mu.Unlock()
	if rw == nil {
		return nil
	}
	return rw.Close()
}

// said is what was written so far, which goes with the response.
func (o *opening) said() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.out
}

func (o *opening) opened(rw io.ReadWriteCloser) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.rw = rw
}
