// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/iprodev/novracore/internal/phase"
)

// What is left of a round of connecting may hang, each for as long as making a way may take
// (buildTimeout): a connection that the network stopped, saying nothing, or whose word of it was
// lost, or one to an address that does not answer. Where none came up there is nothing else to
// wait for. Where one did, to be stopped after its first packets, it is taken all the same once the
// others came to nothing (connect): so the last ones, if they hang, are called off, once nothing
// was done in any for as long as a way that carries on is looked for (lookFirst). By then every
// other that may be tried was begun, as they are a head start apart.

// errHangs is why a try was called off.
var errHangs = fmt.Errorf("it hangs, and is waited for no longer: another way came up, to be stopped after its first packets (%w)", context.DeadlineExceeded)

// making is ctx for making the way of the try that gets through steps: it ends as well, with
// errHangs, once that is not waited for any more. made says that the way is made, or is not.
func (r *round) making(ctx context.Context, steps *phase.Phases) (_ context.Context, made func()) {
	ctx, stop := context.WithCancelCause(ctx)
	set := func(stop context.CancelCauseFunc) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if t := r.going[steps]; t != nil {
			t.stop = stop
		}
	}
	set(stop)
	return ctx, func() {
		set(nil)
		stop(nil)
	}
}

// callOff calls the tries under way off where a way came up in the round, to be stopped, and
// each of them hangs, its way being made, for most. It returns how many they were.
func (r *round) callOff(most time.Duration) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.cameUp && len(r.little) == 0 {
		return 0
	}
	for steps, t := range r.going {
		if t.stop == nil || steps.Still() < most {
			return 0
		}
	}
	for _, t := range r.going {
		t.stop(errHangs)
		t.stop = nil
	}
	return len(r.going)
}

// callOffWhatHangs does that in the round r until ctx is done.
func (e *Engine) callOffWhatHangs(ctx context.Context, r *round) {
	most := max(knob(&lookFirst), 2*e.raceAfter)
	look := time.NewTicker(most / 20)
	defer look.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-look.C:
		}
		if n := r.callOff(most); n > 0 {
			e.log.Info("the ways that connected were stopped after their first packets, and those that are tried yet hang: they are waited for no longer", "ways", n, "after", most.String())
		}
	}
}
