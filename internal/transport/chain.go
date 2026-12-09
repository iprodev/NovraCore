// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"errors"
	"fmt"
)

// ErrBadChain is wrapped by every error ValidateChain returns.
var ErrBadChain = errors.New("transport: invalid chain")

// ValidateChain checks a chain given from the top stage down.
//
// Shape: one or more exits, then an optional session, then an optional
// wire (only directly under a session), then exactly one carrier.
//
// Capabilities: every stage's Requires must be provided by the stage
// directly below it.
func ValidateChain(chain []Spec) error {
	if len(chain) == 0 {
		return fmt.Errorf("%w: empty", ErrBadChain)
	}
	if err := validateShape(chain); err != nil {
		return err
	}
	for i := 0; i < len(chain)-1; i++ {
		upper, lower := chain[i], chain[i+1]
		if !lower.Provides.Has(upper.Requires) {
			return fmt.Errorf("%w: %s %q needs %s but %s %q provides %s",
				ErrBadChain, upper.Kind, upper.Name, upper.Requires,
				lower.Kind, lower.Name, lower.Provides)
		}
	}
	return nil
}

func validateShape(chain []Spec) error {
	i := 0
	for i < len(chain) && chain[i].Kind == KindExit {
		i++
	}
	if i == 0 {
		return fmt.Errorf("%w: must start with an exit, got %s %q",
			ErrBadChain, chain[0].Kind, chain[0].Name)
	}

	if i < len(chain) && chain[i].Kind == KindSession {
		i++
		if i < len(chain) && chain[i].Kind == KindWire {
			i++
		}
	}

	if i != len(chain)-1 || chain[i].Kind != KindCarrier {
		at := chain[min(i, len(chain)-1)]
		return fmt.Errorf("%w: expected a single carrier at the bottom, got %s %q",
			ErrBadChain, at.Kind, at.Name)
	}
	return nil
}
