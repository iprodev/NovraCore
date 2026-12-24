// SPDX-License-Identifier: AGPL-3.0-or-later

// Package chain turns a profile's chain configuration into running stages.
package chain

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// Chain is a built outbound chain, top stage first.
type Chain struct {
	stages []transport.Stage
	// forms are the forms of the stages' handshakes ("whole", "pieces",
	// "sni"), where their options say, for the chain's name.
	forms []string
	// alone: a stage of it holds what one chain may have at a time (Holds).
	alone bool
}

type ref struct {
	kind  transport.Kind
	stage config.Stage
}

// Build looks up every stage of c in reg, validates the chain's shape and
// capabilities, constructs the stages from the bottom up and warms those
// that can connect ahead of use. On error, everything built is closed.
func Build(ctx context.Context, reg *transport.Registry, env transport.Env, c config.Chain) (*Chain, error) {
	refs := refsOf(c)
	specs := make([]transport.Spec, len(refs))
	for i, r := range refs {
		spec, err := reg.Lookup(r.kind, r.stage.Type)
		if err != nil {
			return nil, err
		}
		specs[i] = spec
	}
	if err := transport.ValidateChain(specs); err != nil {
		return nil, err
	}

	built := make([]transport.Stage, len(specs))
	ch := &Chain{stages: built, forms: make([]string, len(specs))}
	for i, r := range refs {
		if r.kind == transport.KindSession {
			ch.forms[i] = r.stage.Form()
		}
		ch.alone = ch.alone || specs[i].Holds != nil && len(specs[i].Holds(r.stage.Options)) > 0
	}
	var below transport.Stage
	for i := len(specs) - 1; i >= 0; i-- {
		st, err := specs[i].New(ctx, env, below, refs[i].stage.Options)
		if err != nil {
			ch.closeFrom(i + 1)
			return nil, fmt.Errorf("chain: %s %q: %w", specs[i].Kind, specs[i].Name, err)
		}
		built[i] = st
		below = st
	}
	for i := len(built) - 1; i >= 0; i-- {
		if w, ok := built[i].(transport.Warmer); ok {
			if err := w.Warm(ctx); err != nil {
				ch.Close()
				return nil, fmt.Errorf("chain: %s: %w", built[i].Name(), err)
			}
		}
	}
	return ch, nil
}

// refsOf lists the stages of c from the top down.
func refsOf(c config.Chain) []ref {
	refs := []ref{{transport.KindExit, c.Exit}}
	for _, via := range c.Via {
		refs = append(refs, ref{transport.KindExit, via})
	}
	if c.Session != nil {
		refs = append(refs, ref{transport.KindSession, *c.Session})
	}
	if c.Wire != nil {
		refs = append(refs, ref{transport.KindWire, *c.Wire})
	}
	return append(refs, ref{transport.KindCarrier, c.Carrier})
}

// Holds returns what c holds while it is up, by what its stages say they
// hold (transport.Spec.Holds): two chains that hold a name in common are
// never up together. A stage the registry does not know holds nothing;
// building the chain says what is wrong with it.
func Holds(reg *transport.Registry, c config.Chain) []string {
	var names []string
	for _, r := range refsOf(c) {
		spec, err := reg.Lookup(r.kind, r.stage.Type)
		if err == nil && spec.Holds != nil {
			names = append(names, spec.Holds(r.stage.Options)...)
		}
	}
	return names
}

// Alone reports whether c holds what one chain may have at a time: another
// with it is to be built once c is closed, not before.
func (c *Chain) Alone() bool { return c.alone }

// Dialer returns the top stage as a stream dialer.
func (c *Chain) Dialer() (transport.StreamDialer, error) {
	d, ok := c.stages[0].(transport.StreamDialer)
	if !ok {
		return nil, errors.New("chain: top stage cannot dial streams")
	}
	return d, nil
}

// PacketDialer returns the top stage as a dialer of datagram sockets, and
// whether the chain carries datagrams at all.
func (c *Chain) PacketDialer() (transport.PacketDialer, bool) {
	d, ok := c.stages[0].(transport.PacketDialer)
	if !ok || !c.stages[0].Capabilities().Has(transport.CapDatagram) {
		return nil, false
	}
	return d, true
}

// Stages returns the chain's stages, from the top down.
func (c *Chain) Stages() []transport.Stage {
	return append([]transport.Stage(nil), c.stages...)
}

// String lists the stages from the top down, for logs.
func (c *Chain) String() string {
	names := make([]string, 0, len(c.stages))
	for i, s := range c.stages {
		if s != nil {
			name := s.Name()
			if i < len(c.forms) && c.forms[i] != "" {
				name += ":" + c.forms[i]
			}
			names = append(names, name)
		}
	}
	return strings.Join(names, " > ")
}

// Close closes every stage from the top down.
func (c *Chain) Close() error {
	return c.closeFrom(0)
}

func (c *Chain) closeFrom(i int) error {
	var errs []error
	for ; i < len(c.stages); i++ {
		if c.stages[i] != nil {
			errs = append(errs, c.stages[i].Close())
		}
	}
	return errors.Join(errs...)
}
