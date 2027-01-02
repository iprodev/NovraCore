// SPDX-License-Identifier: AGPL-3.0-or-later

package hostrtc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/iprodev/novracore/internal/phase"
)

// opensNothing is a host whose channels never open.
type opensNothing struct{ opened chan int64 }

func (h opensNothing) Open(id int64, _, _ string) error { h.opened <- id; return nil }
func (h opensNothing) Send(int64, int64, []byte) error  { return nil }
func (h opensNothing) Close(int64)                      {}

// Of what the page tells of a connection being made, that a relay gave an address, or refused
// with an error of its own, or that ICE connected, is somebody's answer; the browser's own
// errors, from 700 on, and how it goes about it, are not.
func TestWhoAnsweredByWhatThePageTells(t *testing.T) {
	for _, tc := range []struct {
		note string
		want phase.Whom
	}{
		{"ICE checking", phase.Nobody},
		{"turn:192.0.2.1:3478?transport=udp answered 701 TURN allocate request timed out.", phase.Nobody},
		{"a relay answered 701", phase.Nobody},
		{"a relay answered nothing", phase.Nobody},
		{"a relay gave an IPv4 address", phase.Outside},
		{"turn:192.0.2.1:3478?transport=udp answered 401 Unauthorized", phase.Outside},
		{"ICE connected", phase.Outside},
		{"ICE completed", phase.Outside},
	} {
		h := opensNothing{make(chan int64, 1)}
		b := New(h)
		steps := phase.New()
		ctx, stop := context.WithTimeout(phase.With(t.Context(), steps), 5*time.Second)
		done := make(chan struct{})
		go func() {
			defer close(done)
			b.Dial(ctx, "", "", nil)
		}()
		b.Note(<-h.opened, tc.note)
		if got := steps.Answered(); got != tc.want {
			t.Errorf("%q: %v answered, not %v", tc.note, got, tc.want)
		}
		stop()
		<-done
	}
}

// Where the host's WebRTC can open no channel, whatever the network, the engine's own goes in its
// place; where it has found no address of the device so far, beside it, and of the two the one that
// opens first is taken and the other let go. Where the network lets none of the host's through, the
// engine's is not asked.
func TestTheEnginesOwnInThePlaceOfTheHosts(t *testing.T) {
	const second = time.Second
	no := errors.New("no")
	for _, tc := range []struct {
		name string
		host func(p *Port) // what the host does of channel 1, from when it is asked for
		own  time.Duration // after how long the engine's own opens,
		err  error         // or fails so at once
		by   string        // who opened the channel: "host", "own" or nobody
		at   time.Duration // when that is known
		why  string        // why the engine's own was asked
		left []string      // what of the two is let go: "host", "own"
		ends time.Duration // after how long the try is given up, where it is
	}{
		{name: "the host opens it", host: func(p *Port) { time.Sleep(second); p.Bridge.Opened(1) }, by: "host", at: second},
		{name: "ICE failed", host: func(p *Port) {
			time.Sleep(second)
			p.Told(`{"op":"closed","id":1,"failure":"ICE failed","unable":false}`)
		},
			own: second, at: second},
		{name: "the browser cannot", host: func(p *Port) { p.Told(`{"op":"closed","id":1,"failure":"it has no WebRTC","unable":true}`) },
			own: second, by: "own", at: second, why: "it has no WebRTC"},
		{name: "nor the engine's own", host: func(p *Port) { p.Told(`{"op":"closed","id":1,"failure":"it has no WebRTC","unable":true}`) },
			err: no, why: "it has no WebRTC"},
		{name: "the page ends", host: func(p *Port) { time.Sleep(second); p.Bridge.Gone("its renderer ended") },
			own: second, by: "own", at: 2 * second, why: "its renderer ended"},
		{name: "no address, and the engine's own opens", host: func(p *Port) { p.Told(`{"op":"none","id":1,"text":"it found none"}`) },
			own: second, by: "own", at: second, why: "it found none", left: []string{"host"}},
		{name: "no address, for there is no network; then the host opens",
			host: func(p *Port) { p.Bridge.None(1, "it found none"); time.Sleep(5 * second); p.Bridge.Opened(1) },
			err:  no, by: "host", at: 5 * second, why: "it found none"},
		{name: "no address, and the host is sooner after all",
			host: func(p *Port) { p.Bridge.None(1, "it found none"); time.Sleep(second); p.Bridge.Opened(1) },
			own:  3 * second, by: "host", at: second, why: "it found none", left: []string{"own"}},
		{name: "no address, and neither opens", host: func(p *Port) { p.Bridge.None(1, "it found none"); time.Sleep(second); p.Bridge.Closed(1, "ICE failed") },
			err: no, at: second, why: "it found none"},
		{name: "no address, and then it says that it cannot",
			host: func(p *Port) { p.Bridge.None(1, "it found none"); time.Sleep(second); p.Bridge.Unable(1, "it cannot") },
			own:  3 * second, by: "own", at: 3 * second, why: "it found none"},
		{name: "given up", host: func(p *Port) { p.Bridge.None(1, "it found none") },
			own: 3 * second, at: 2 * second, ends: 2 * second, why: "it found none", left: []string{"host", "own"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var p *Port
				left := map[string]bool{}
				p = NewPort(func(m string) error {
					switch {
					case strings.Contains(m, `"op":"open"`):
						go tc.host(p)
					case strings.Contains(m, `"op":"close"`):
						left["host"] = true
					}
					return nil
				})
				why := ""
				mine, far := net.Pipe()
				defer far.Close()
				own := func(ctx context.Context, w string) (net.Conn, error) {
					why = w
					if tc.err != nil {
						return nil, tc.err
					}
					time.Sleep(tc.own) // even where nobody wants it any more
					return closes{mine, func() { left["own"] = true }}, nil
				}
				ctx := t.Context()
				if tc.ends > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.ends)
					defer cancel()
				}
				start := time.Now()
				conn, err := p.Bridge.Dial(ctx, "", "", own)
				at := time.Since(start)
				by := ""
				if _, ok := conn.(closes); ok {
					by = "own"
				} else if conn != nil {
					by = "host"
				}
				time.Sleep(10 * second)
				synctest.Wait()
				if by != tc.by || (err == nil) != (tc.by != "") || at != tc.at || why != tc.why {
					t.Errorf("by %q after %v, why %q, %v; not by %q after %v, why %q", by, at, why, err, tc.by, tc.at, tc.why)
				}
				want := map[string]bool{}
				for _, l := range tc.left {
					want[l] = true
				}
				if fmt.Sprint(left) != fmt.Sprint(want) {
					t.Errorf("let go: %v, not %v", left, want)
				}
			})
		})
	}
}

// A host that is gone for good is not asked any more.
func TestAHostThatIsOver(t *testing.T) {
	asked := 0
	p := NewPort(func(string) error { asked++; return nil })
	p.Bridge.Over("there is no WebView")
	mine, far := net.Pipe()
	defer far.Close()
	conn, err := p.Bridge.Dial(t.Context(), "", "", func(_ context.Context, why string) (net.Conn, error) {
		if why != "there is no WebView" {
			t.Errorf("why: %q", why)
		}
		return mine, nil
	})
	if err != nil || conn != mine || asked > 0 {
		t.Errorf("%v, %v, asked %d times", conn, err, asked)
	}
}

// closes tells when it is closed.
type closes struct {
	net.Conn
	told func()
}

func (c closes) Close() error { c.told(); return c.Conn.Close() }
