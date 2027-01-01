// SPDX-License-Identifier: AGPL-3.0-or-later

package hostrtc

import (
	"context"
	"testing"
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
