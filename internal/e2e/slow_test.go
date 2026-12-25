// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// saidLog keeps what a log says, and says it as well where the tests' logs are
// asked for.
type saidLog struct {
	mu    sync.Mutex
	lines []saidLine
}

type saidLine struct {
	at         time.Time
	what, more string
}

func (l *saidLog) logger() *slog.Logger {
	var out slog.Handler
	if e := e2eLogger(); e != nil {
		out = e.Handler()
	}
	return slog.New(saidHandler{l, out})
}

// with are the lines with one of the words in them, and all said within a few
// seconds of the first of those.
func (l *saidLog) with(words ...string) (n int, around string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var first time.Time
	for _, line := range l.lines {
		if slices.ContainsFunc(words, func(w string) bool { return strings.Contains(line.what, w) }) {
			if n++; n == 1 {
				first = line.at
			}
		}
	}
	for _, line := range l.lines {
		if d := line.at.Sub(first); n > 0 && d > -10*time.Second && d < 5*time.Second {
			around += fmt.Sprintf("\n%8.2f %s%s", d.Seconds(), line.what, line.more)
		}
	}
	return n, around
}

type saidHandler struct {
	l   *saidLog
	out slog.Handler
}

func (h saidHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h saidHandler) Handle(ctx context.Context, r slog.Record) error {
	line := saidLine{at: r.Time, what: r.Message}
	r.Attrs(func(a slog.Attr) bool { line.more += " " + a.String(); return true })
	h.l.mu.Lock()
	h.l.lines = append(h.l.lines, line)
	h.l.mu.Unlock()
	if h.out != nil {
		return h.out.Handle(ctx, r)
	}
	return nil
}

func (h saidHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if h.out != nil {
		h.out = h.out.WithAttrs(attrs)
	}
	return h
}

func (h saidHandler) WithGroup(name string) slog.Handler {
	if h.out != nil {
		h.out = h.out.WithGroup(name)
	}
	return h
}

// chat is a connection through the tunnel on which a message goes every half
// second, and is echoed.
type chat struct {
	mu   sync.Mutex
	sent []time.Time
	took []time.Duration // of those answered, in their order
}

func (b *stuckBench) chat(t *testing.T) *chat {
	t.Helper()
	conn, err := net.Dial("tcp", b.socks)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	dst, _ := transport.ParseAddress(b.echo)
	if err := socks5.Connect(conn, dst); err != nil {
		t.Fatal(err)
	}
	c := &chat{}
	go func() {
		for m := make([]byte, 200); ; time.Sleep(500 * time.Millisecond) {
			c.mu.Lock()
			c.sent = append(c.sent, time.Now())
			c.mu.Unlock()
			if _, err := conn.Write(m); err != nil {
				return
			}
		}
	}()
	go func() {
		for m := make([]byte, 200); ; {
			if _, err := io.ReadFull(conn, m); err != nil {
				return
			}
			c.mu.Lock()
			c.took = append(c.took, time.Since(c.sent[len(c.took)]))
			c.mu.Unlock()
		}
	}()
	return c
}

// within is how many messages were answered within d, of all those sent as
// long ago; and the middle one of the times taken.
func (c *chat) within(d time.Duration) (in, all int, mid time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, at := range c.sent {
		if i < len(c.took) || time.Since(at) > d {
			all++
		}
		if i < len(c.took) && c.took[i] <= d {
			in++
		}
	}
	if took := slices.Sorted(slices.Values(c.took)); len(took) > 0 {
		mid = took[len(took)/2]
	}
	return in, all, mid
}

// An upload over a line that takes 90 KB a second goes over it as fast as the
// line does, whatever kind of way it is; the messages beside it are answered
// within 3 s; and the way, which carries all the while, is not taken for one
// the network stopped, nor lost, nor left.
func TestAnUploadOnASlowLineKeepsTheWay(t *testing.T) {
	const (
		rate = 90_000
		size = 2 << 20
	)
	for _, kind := range []string{"cdn", "xhttp", "tls", "scrambled", "ssh", "quic", "webrtc"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			b := newStuckBench(t, ctx, kind)
			c := b.chat(t)
			b.line.up.Store(rate)
			began := time.Now()
			b.upload(t, size)
			for most := 3 * size / rate * time.Second; b.got.Load() < size && time.Since(began) < most; {
				time.Sleep(20 * time.Millisecond)
			}
			lasted := time.Since(began)
			share := float64(b.got.Load()) / rate / lasted.Seconds()
			in, all, mid := c.within(3 * time.Second)
			t.Logf("%d KB in %v, %.0f %% of the line; of %d messages %d answered within 3 s, half within %v", b.got.Load()/1000, lasted.Round(100*time.Millisecond), 100*share, all, in, mid.Round(10*time.Millisecond))
			if share < 0.8 { // what a way itself says takes a tenth of the line
				t.Errorf("the upload took %.0f %% of the line", 100*share)
			}
			if in < all*9/10 { // on a machine that does much else
				t.Errorf("of %d messages beside it, %d were answered within 3 s", all, in)
			}
			if n, said := b.said.with("the network stopped the connection before", "a way to the server was lost", "nothing comes on the connection any more", "moved to another way", "connecting again"); n > 0 {
				t.Errorf("the way was taken for stopped, lost or left, %d times:%s", n, said)
			}
			if st := b.eng.Status(); st.State != engine.StateConnected {
				t.Errorf("not connected any more: %+v", st)
			}
		})
	}
}
