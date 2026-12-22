// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"fmt"
	"slices"
	"testing"

	"github.com/iprodev/novracore/internal/config"
)

// The chains of a session keep their indexes when its profile's ways are
// others: those gone are off, new ones come after, and the profile's order
// is that of now.
func TestASessionsWaysKeepTheirIndexes(t *testing.T) {
	way := func(name string) config.Chain {
		return config.Chain{Exit: config.Stage{Type: "relay"}, Carrier: config.Stage{Type: "direct", Options: fmt.Appendf(nil, `{"type":"direct","name":%q}`, name)}}
	}
	names := func(chains []config.Chain) (out []string) {
		for _, c := range chains {
			n := string(c.Carrier.Options)
			n = n[len(`{"type":"direct","name":"`) : len(n)-2]
			if c.Off {
				n = "-" + n
			}
			out = append(out, n)
		}
		return out
	}
	s := &session{}
	s.hold(config.Profile{ID: "p", Chains: []config.Chain{way("a"), way("b"), way("c")}})
	for _, step := range []struct {
		now   []string
		held  []string
		order []int
	}{
		{[]string{"d", "c", "a"}, []string{"a", "-b", "c", "d"}, []int{3, 2, 0}},
		{[]string{"b", "d"}, []string{"-a", "b", "-c", "d"}, []int{1, 3}},
		{[]string{"-b", "a", "a"}, []string{"a", "-b", "-c", "-d", "a"}, []int{1, 0, 4}},
	} {
		p := config.Profile{ID: "p"}
		for _, n := range step.now {
			c := way(n[len(n)-1:])
			c.Off = n[0] == '-'
			p.Chains = append(p.Chains, c)
		}
		s.take(p)
		h := s.held()
		if got := names(h.Chains); !slices.Equal(got, step.held) || !slices.Equal(h.order, step.order) {
			t.Fatalf("given %q: %q in %v, want %q in %v", step.now, got, h.order, step.held, step.order)
		}
		if got := names(h.now()); !slices.Equal(got, step.now) {
			t.Fatalf("the profile's: %q, want %q", got, step.now)
		}
		if got := h.places([]int{1, 0}); got[0] != step.order[1] || got[1] != step.order[0] {
			t.Fatalf("places %v", got)
		}
	}
}
