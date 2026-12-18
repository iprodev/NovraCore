// SPDX-License-Identifier: AGPL-3.0-or-later

package phase

import (
	"context"
	"testing"
	"time"
)

func TestFirstMarkIsKept(t *testing.T) {
	p := New()
	ctx := With(context.Background(), p)
	Mark(ctx, Connect)
	time.Sleep(20 * time.Millisecond)
	Mark(ctx, Handshake)
	Mark(ctx, Connect) // a second connection: the first is kept
	got := p.Milliseconds()
	if len(got) != 2 || got[Connect] < 1 || got[Handshake] < 20 || got[Connect] >= got[Handshake] {
		t.Errorf("got %v", got)
	}
	// Nowhere to mark: nothing happens.
	Mark(context.Background(), Up)
	Mark(nil, Up) //nolint:staticcheck // a nil context is allowed
	var none *Phases
	none.Mark(Up)
	if none.Milliseconds() != nil || New().Milliseconds() != nil {
		t.Error("steps with none done")
	}
}
