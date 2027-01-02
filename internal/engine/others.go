// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

const (
	// otherWait is how long a connection waits for another profile's
	// chain to be built, and otherRest how long after a build failed the
	// next is tried: until then what the rules send through it fails at
	// once.
	otherWait = 45 * time.Second
	otherRest = 30 * time.Second
)

// notCurrent is the generation of a session that is never the engine's
// current one.
const notCurrent = ^uint64(0)

// publishOthers tells subscribers how the other chains are.
func (e *Engine) publishOthers() { e.publishStatus() }

// Others gathers the profiles the rules of a routing section send
// destinations through, other than the one that connects, with lookup.
func Others(c router.Config, connected string, lookup func(id string) (config.Profile, error)) (map[string]config.Profile, error) {
	out := map[string]config.Profile{}
	for _, id := range c.Outbounds() {
		if id == connected {
			continue
		}
		p, err := lookup(id)
		if err != nil {
			return nil, fmt.Errorf("the profile %q a rule sends destinations through: %w", id, err)
		}
		out[id] = p
	}
	return out, nil
}

// OtherStatus is what is known of the chain of a profile the rules send
// destinations through.
type OtherStatus struct {
	Profile string `json:"profile"`
	Name    string `json:"name,omitempty"`
	// State is "idle" until something is sent through it, then
	// "connecting", "connected" or "failed".
	State string `json:"state"`
	Chain string `json:"chain,omitempty"`
	Error string `json:"error,omitempty"`
}

// others are the chains of the profiles a session's rules name, built when
// something is first sent through one, kept while they carry traffic and
// built again when they stop, until the session ends.
type others struct {
	e *Engine
	s *session

	mu    sync.Mutex
	sides map[string]*side
}

// side is one profile's chain.
type side struct {
	profile config.Profile
	out     *outbound
	state   string
	chain   string
	err     error
	failed  time.Time
	// built is closed when the build under way ends.
	built chan struct{}
}

// othersFor returns the session's other chains, or nil when its rules name
// no other profile.
func (e *Engine) othersFor(s *session) *others {
	if len(s.options.Others) == 0 {
		return nil
	}
	o := &others{e: e, s: s, sides: map[string]*side{}}
	for id, p := range s.options.Others {
		o.sides[id] = &side{profile: p, out: newOutbound(), state: "idle"}
	}
	e.mu.Lock()
	e.others = o
	e.mu.Unlock()
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		<-s.ctx.Done()
		e.mu.Lock()
		if e.others == o {
			e.others = nil
		}
		e.mu.Unlock()
		o.mu.Lock()
		defer o.mu.Unlock()
		for _, sd := range o.sides {
			if ch := sd.out.set(nil); ch != nil {
				ch.Close()
			}
		}
	}()
	return o
}

// errNoOther is what is dialled through a profile that is not there.
var errNoOther = errors.New("no such profile")

// up returns the outbound of a profile's chain if that is up, and nil otherwise.
func (o *others) up(id string) *outbound {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if sd := o.sides[id]; sd != nil && sd.out.carriesStreams() {
		return sd.out
	}
	return nil
}

// get returns the outbound of a profile's chain, building the chain if it
// is not up, and waiting at most otherWait for it.
func (o *others) get(ctx context.Context, id string) (*outbound, error) {
	if o == nil {
		return nil, &transport.DialError{Code: transport.DialNetworkUnreachable, Err: fmt.Errorf("the profile %q: %w", id, errNoOther)}
	}
	o.mu.Lock()
	sd, ok := o.sides[id]
	if !ok {
		o.mu.Unlock()
		return nil, &transport.DialError{Code: transport.DialNetworkUnreachable, Err: fmt.Errorf("the profile %q: %w", id, errNoOther)}
	}
	if sd.out.carriesStreams() {
		o.mu.Unlock()
		return sd.out, nil
	}
	if sd.built == nil {
		if sd.state == "failed" && time.Since(sd.failed) < otherRest {
			err := sd.err
			o.mu.Unlock()
			return nil, &transport.DialError{Code: transport.DialNetworkUnreachable, Err: fmt.Errorf("the profile %q did not connect: %w", id, err)}
		}
		sd.built = make(chan struct{})
		sd.state, sd.err = "connecting", nil
		o.build(id, sd)
	}
	built := sd.built
	o.mu.Unlock()
	o.e.publishOthers()

	wait, cancel := context.WithTimeout(ctx, otherWait)
	defer cancel()
	select {
	case <-built:
	case <-wait.Done():
		return nil, &transport.DialError{Code: transport.DialTimeout, Err: fmt.Errorf("the profile %q is still connecting", id)}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if sd.out.carriesStreams() {
		return sd.out, nil
	}
	return nil, &transport.DialError{Code: transport.DialNetworkUnreachable, Err: fmt.Errorf("the profile %q did not connect: %w", id, sd.err)}
}

// build builds a profile's chain in the background, as the engine builds
// the connected one's: its chains raced, the one that connected last on
// this network first, resolvers and endpoints searched for. Once up it is
// watched like the connected one, and when it stops carrying traffic it is
// dropped, to be built again by the next connection sent through it.
// o.mu is held.
func (o *others) build(id string, sd *side) {
	s := o.s
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		// A session of its own, which is never the engine's current one:
		// its attempts do not show in the status as the connected
		// profile's.
		alone := &session{gen: notCurrent, settings: s.settings, ctx: s.ctx}
		alone.hold(sd.profile)
		ev := o.e.connect(s.ctx, alone, false, 0)
		o.mu.Lock()
		switch {
		case ev.chain != nil && s.ctx.Err() == nil:
			sd.out.set(ev.chain)
			sd.state, sd.chain, sd.err = "connected", ev.chain.String(), nil
			o.e.log.Info("another profile's chain is up, for what the rules send through it", "profile", id, "chain", sd.chain)
			o.watch(id, sd, ev)
		case ev.chain != nil:
			ev.chain.Close()
		default:
			err := ev.err
			if err == nil {
				err = errors.New("connecting was called off")
			}
			sd.state, sd.err, sd.failed = "failed", err, time.Now()
			o.e.log.Warn("another profile's chain did not connect", "profile", id, "err", err)
		}
		close(sd.built)
		sd.built = nil
		o.mu.Unlock()
		o.e.publishOthers()
	}()
}

// watch watches a chain that is up until the session ends or the chain no
// longer carries traffic. o.mu is held.
func (o *others) watch(id string, sd *side, ev event) {
	s := o.s
	targets := s.settings.Health.Targets
	if len(targets) == 0 {
		return
	}
	interval := time.Duration(s.settings.Health.IntervalS) * time.Second
	if o.e.healthInterval > 0 {
		interval = o.e.healthInterval
	}
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		err := o.e.watch(s.ctx, sd.out, ev.chain, targets, interval, nil, watchNotes{})
		if err == nil {
			return
		}
		o.mu.Lock()
		if ch := sd.out.set(nil); ch != nil {
			ch.Close()
		}
		sd.state, sd.chain, sd.err = "idle", "", nil
		o.mu.Unlock()
		o.e.log.Warn("another profile's chain stopped carrying traffic; it is built again when needed", "profile", id, "err", err)
		o.e.publishOthers()
	}()
}

// status says how the other chains are.
func (o *others) status() []OtherStatus {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []OtherStatus
	for id, sd := range o.sides {
		st := OtherStatus{Profile: id, Name: sd.profile.Name, State: sd.state, Chain: sd.chain}
		if sd.err != nil && sd.state == "failed" {
			st.Error = sd.err.Error()
		}
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b OtherStatus) int {
		switch {
		case a.Profile < b.Profile:
			return -1
		case a.Profile > b.Profile:
			return 1
		}
		return 0
	})
	return out
}
