// SPDX-License-Identifier: AGPL-3.0-or-later

package hostrtc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/transport"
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
			b.Dial(ctx, "", "")
		}()
		b.Note(<-h.opened, tc.note)
		if got := steps.Answered(); got != tc.want {
			t.Errorf("%q: %v answered, not %v", tc.note, got, tc.want)
		}
		stop()
		<-done
	}
}

// Whether it is the host's WebRTC that can open no channel, or the network that lets none
// through, is told apart; one that is gone can open none, and one that is over is not asked.
func TestWhenTheHostsWebRTCCannot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tell   func(p *Port)
		unable bool
		asked  bool // the next time too
	}{
		{"the browser cannot", func(p *Port) { p.Told(`{"op":"closed","id":1,"failure":"it finds no address","unable":true}`) }, true, true},
		{"ICE failed", func(p *Port) { p.Told(`{"op":"closed","id":1,"failure":"ICE failed","unable":false}`) }, false, true},
		{"the page is gone", func(p *Port) { p.Bridge.Gone("its renderer ended") }, true, true},
		{"the app took it back", func(p *Port) { p.Bridge.Over("there is no WebView") }, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			posted := make(chan string, 2)
			p := NewPort(func(m string) error { posted <- m; return nil })
			failed := make(chan error, 1)
			dial := func() {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				_, err := p.Bridge.Dial(ctx, "", "")
				failed <- err
			}
			go dial()
			<-posted
			tc.tell(p)
			err := <-failed
			if why := transport.RTCUnable(""); errors.As(err, &why) != tc.unable {
				t.Errorf("%v: unable should be %v", err, tc.unable)
			}
			go dial()
			select {
			case <-posted:
				if !tc.asked {
					t.Error("it was asked again")
				}
				p.Bridge.Gone("the test is over")
				<-failed
			case err := <-failed:
				if why := transport.RTCUnable(""); tc.asked || !errors.As(err, &why) {
					t.Errorf("not asked again: %v", err)
				}
			}
		})
	}
}
