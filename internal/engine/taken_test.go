// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// heardStage is a stage that says of its session's way what the test has it say.
type heardStage struct {
	mu     sync.Mutex
	own    transport.OwnWay
	gone   bool
	filled bool // its way is (transport.Prover)
	proof  transport.Proof
	fresh  int // how often another connection was asked for (transport.Freshener)
}

func (h *heardStage) Fresh() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fresh++
	return true
}

func (h *heardStage) Name() string                       { return "heard" }
func (h *heardStage) Capabilities() transport.Capability { return transport.CapStream }
func (h *heardStage) Close() error                       { return nil }
func (h *heardStage) Silence() time.Duration             { return 0 }
func (h *heardStage) Heard() time.Time                   { return time.Now() }
func (h *heardStage) Shares() bool                       { return true }

func (h *heardStage) DialStream(ctx context.Context, _ transport.Address) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (h *heardStage) say(own transport.OwnWay, gone bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.own, h.gone = own, gone
}

func (h *heardStage) Own() (transport.OwnWay, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.own, !h.gone
}

func (h *heardStage) Standing() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.gone
}

func (h *heardStage) Taken() uint64 { own, _ := h.Own(); return own.Taken }

func (h *heardStage) Proof() (transport.Proof, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.proof, h.filled
}

// prove has its way be filled, which stands as p says.
func (h *heardStage) prove(p transport.Proof) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.proof, h.filled = p, true
}

// heardChain is a chain of such a stage.
func heardChain(t *testing.T) (*chain.Chain, *heardStage) {
	t.Helper()
	h := &heardStage{}
	reg := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, {
		Kind: transport.KindExit, Name: "heard", Requires: transport.CapStream, Provides: transport.CapStream,
		New: func(context.Context, transport.Env, transport.Stage, json.RawMessage) (transport.Stage, error) {
			return h, nil
		},
	}} {
		if err := reg.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	ch, err := chain.Build(context.Background(), reg, transport.Env{}, config.Chain{Exit: config.Stage{Type: "heard"}, Carrier: config.Stage{Type: "direct"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ch.Close() })
	return ch, h
}

// A way that takes what an upload left to go is one that carries, though what is
// asked over it to see that waits behind the upload and is not answered.
func TestAWayThatTakesAnUploadIsTaken(t *testing.T) {
	ch, h := heardChain(t)
	h.say(transport.OwnWay{Taken: provesTaken - 1}, false)
	time.AfterFunc(200*time.Millisecond, func() { h.say(transport.OwnWay{Taken: provesTaken}, false) })
	began := time.Now()
	if err := probedOrTaken(ch, make(chan error)); err != nil || time.Since(began) < 200*time.Millisecond || time.Since(began) > time.Second {
		t.Errorf("%v after %v", err, time.Since(began))
	}
	h.say(transport.OwnWay{}, false)
	probed := make(chan error, 1)
	probed <- errStuck
	if err := probedOrTaken(ch, probed); !errors.Is(err, errStuck) {
		t.Errorf("a probe that failed: %v", err)
	}
}

// A way that is filled and goes silent before what was asked over it is answered is one
// that was stopped, and is not waited for until that is given up; of one that is not
// filled, as those over DNS are not, it may be that it is slow.
func TestAWayThatGoesSilentMeanwhileIsStopped(t *testing.T) {
	setKnobs(func() { provesSilent = 300 * time.Millisecond })
	t.Cleanup(func() { setKnobs(func() { provesSilent = 2500 * time.Millisecond }) })
	ch, h := heardChain(t)
	silent := func() { h.say(transport.OwnWay{Silent: 400 * time.Millisecond}, false) }
	time.AfterFunc(100*time.Millisecond, silent)
	probed := make(chan error, 1)
	time.AfterFunc(500*time.Millisecond, func() { probed <- errStuck })
	if err := probedOrTaken(ch, probed); !errors.Is(err, errStuck) {
		t.Errorf("one that is not filled: %v", err)
	}
	h.say(transport.OwnWay{Silent: 100 * time.Millisecond}, false)
	h.mu.Lock()
	h.filled = true
	h.mu.Unlock()
	time.AfterFunc(100*time.Millisecond, silent)
	if err := probedOrTaken(ch, make(chan error)); !errors.Is(err, errChoked) {
		t.Errorf("one that is filled: %v", err)
	}
}

// What was asked through a chain may be answered over another's way in the
// session they share: the chain counts as one that answers only where its own
// way does.
func TestAChainAnswersOverItsOwnWay(t *testing.T) {
	setKnobs(func() { provesSilent = 300 * time.Millisecond })
	t.Cleanup(func() { setKnobs(func() { provesSilent = 2500 * time.Millisecond }) })
	ch, h := heardChain(t)
	ctx := context.Background()
	if h.say(transport.OwnWay{}, false); !answersItself(ctx, ch) {
		t.Error("a way that owes nothing")
	}
	if h.say(transport.OwnWay{Silent: 400 * time.Millisecond}, false); answersItself(ctx, ch) {
		t.Error("a way silent for longer than one takes to be taken for stopped")
	}
	h.say(transport.OwnWay{Silent: 100 * time.Millisecond}, false)
	time.AfterFunc(100*time.Millisecond, func() { h.say(transport.OwnWay{}, false) })
	if !answersItself(ctx, ch) {
		t.Error("a way that answered a moment later")
	}
	if h.say(transport.OwnWay{}, true); answersItself(ctx, ch) {
		t.Error("a way that was lost")
	}
}

// What moved through the tunnel is what came and what the servers took, of one
// chain after another: never less than it was.
func TestWhatMoved(t *testing.T) {
	o := newOutbound()
	is := func(want uint64) {
		t.Helper()
		if got := o.moved(); got != want {
			t.Errorf("%d moved, not %d", got, want)
		}
	}
	is(0)
	a, ha := heardChain(t)
	b, hb := heardChain(t)
	o.set(a)
	o.received.Add(1000)
	ha.say(transport.OwnWay{Taken: 500}, false)
	is(1500)
	ha.say(transport.OwnWay{Taken: 800}, false)
	is(1800)
	o.set(nil)
	is(1800)
	hb.say(transport.OwnWay{Taken: 100}, false)
	o.set(b)
	is(1900)
	o.received.Add(50)
	hb.say(transport.OwnWay{Taken: 300}, false)
	is(2150)
}

// Another connection is made in the place of a way that says its own small words alone, and
// once that one answers what the first did not the first was stopped by the network. Not
// where nothing was heard on it for a while and it is not known to be silent: the device
// slept, and wakes, and its connections are gone whatever the network does.
func TestADeviceThatWakesSaysNothingOfTheNetwork(t *testing.T) {
	for _, tc := range []struct {
		heard   time.Duration // how long before
		counted int
	}{{2 * time.Second, 1}, {4 * time.Minute, 0}} {
		ch, h := heardChain(t)
		now := time.Now()
		h.say(transport.OwnWay{Made: now.Add(-5 * time.Minute), Heard: now.Add(-tc.heard)}, false)
		counted := 0
		answered := watchNotes{stopped: func(transport.OwnWay) { counted++ }}.instead(ch)
		h.say(transport.OwnWay{Made: now, Heard: now}, false)
		if answered(); counted != tc.counted || h.fresh != 1 {
			t.Errorf("heard of %v before: counted as stopped %d times, another connection made %d times", tc.heard, counted, h.fresh)
		}
	}
}
