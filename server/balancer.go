// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Balancer chooses an outbound for each connection the rules send to its tag, as Xray's
// balancers do.
type Balancer struct {
	Tag string `json:"tag"`
	// Selector are the outbounds it chooses among: those whose tags begin with one of
	// these. OutboundDirect may be one of them.
	Selector []string `json:"selector"`
	// FallbackTag is the outbound that takes the connection where none of them will do;
	// without it, that is where Routing.Default says.
	FallbackTag string `json:"fallback_tag,omitempty"`
	// Strategy is how it chooses.
	Strategy Strategy `json:"strategy,omitzero"`
}

// Strategy is how a balancer chooses.
type Strategy struct {
	// Type is StrategyRandom (if empty), StrategyRoundRobin, StrategyLeastPing or
	// StrategyLeastLoad. The last two choose by what an observatory sees, and need one.
	Type string `json:"type,omitempty"`
	// Settings are those of StrategyLeastLoad.
	Settings *LeastLoad `json:"settings,omitempty"`
}

// The ways a balancer chooses. What an observatory sees to be dead is left out by all.
const (
	// StrategyRandom takes any, and StrategyRoundRobin each in turn.
	StrategyRandom     = "random"
	StrategyRoundRobin = "round_robin"
	// StrategyLeastPing takes the one that answered soonest.
	StrategyLeastPing = "least_ping"
	// StrategyLeastLoad takes the steadiest: those whose answers take the most equal
	// time (LeastLoad).
	StrategyLeastLoad = "least_load"
)

// LeastLoad says which outbounds StrategyLeastLoad takes. They are looked at from the
// steadiest on: by the standard deviation of the time their answers took.
type LeastLoad struct {
	// Expected is how many it takes, for connections to be spread over: 1 if not given.
	Expected int `json:"expected,omitempty"`
	// MaxRTT, if given, leaves out those that take as long as this or longer ("1s").
	MaxRTT string `json:"max_rtt,omitempty"`
	// Tolerance, if given, leaves out those more of whose probes failed: 0.01 is one in
	// a hundred.
	Tolerance float64 `json:"tolerance,omitempty"`
	// Baselines are deviations, from the smallest on: all outbounds under the first that
	// has as many as Expected under it are taken. With no Expected, those under a
	// baseline are taken and no others.
	Baselines []string `json:"baselines,omitempty"`
	// Costs make outbounds look less steady, or more: a deviation is multiplied by the
	// square root of the cost.
	Costs []Cost `json:"costs,omitempty"`
}

// Cost is what outbounds cost whose tags hold Match, or, with Regexp, are matched by it.
// Without a Value, it is the number in what was matched.
type Cost struct {
	Regexp bool    `json:"regexp,omitempty"`
	Match  string  `json:"match"`
	Value  float64 `json:"value,omitempty"`
}

const maxBalancers = 64

// balancer is a Balancer ready to choose.
type balancer struct {
	Balancer
	// tags are the outbounds it chooses among, in the order of the file, and udp those
	// of them that carry UDP.
	tags, udp []string
	maxRTT    time.Duration
	baselines []time.Duration
	costs     map[string]float64 // by tag; 1 for those that are not in it
	turn      atomic.Uint64
}

// newBalancer makes b, a balancer of r, ready.
func newBalancer(b Balancer, r *Routing) (*balancer, error) {
	if !goodTag(b.Tag) {
		return nil, errors.New("tag: 1 to 64 of a-z, 0-9, - and _")
	}
	out := &balancer{Balancer: b, costs: map[string]float64{}}
	if len(b.Selector) == 0 || slices.Contains(b.Selector, "") {
		return nil, errors.New("selector: the tags of outbounds, or how they begin")
	}
	out.tags = r.selected(b.Selector)
	if len(out.tags) == 0 {
		return nil, fmt.Errorf("selector: no outbound's tag begins with %s", strings.Join(b.Selector, ", "))
	}
	for _, tag := range out.tags {
		if !slices.ContainsFunc(r.Outbounds, func(o Outbound) bool { return o.Tag == tag && o.Type == OutboundHTTP }) {
			out.udp = append(out.udp, tag)
		}
	}
	if f := b.FallbackTag; f != "" && f != OutboundDirect && f != OutboundBlock && !slices.ContainsFunc(r.Outbounds, func(o Outbound) bool { return o.Tag == f }) {
		return nil, fmt.Errorf("fallback_tag: there is no outbound %q", f)
	}
	switch b.Strategy.Type {
	case "", StrategyRandom, StrategyRoundRobin:
	case StrategyLeastPing, StrategyLeastLoad:
		watched, err := planOf(r)
		if err != nil {
			return nil, err
		}
		if watched == nil || !slices.ContainsFunc(watched.outbounds, func(o Outbound) bool { return slices.Contains(out.tags, o.Tag) }) {
			return nil, fmt.Errorf("strategy: %s chooses by what an observatory sees: an observatory or a burst_observatory has to try its outbounds", b.Strategy.Type)
		}
	default:
		return nil, fmt.Errorf("strategy: %q is not %s, %s, %s or %s", b.Strategy.Type, StrategyRandom, StrategyRoundRobin, StrategyLeastPing, StrategyLeastLoad)
	}
	set := b.Strategy.Settings
	if set == nil {
		return out, nil
	}
	if b.Strategy.Type != StrategyLeastLoad {
		return nil, fmt.Errorf("strategy: settings: only %s has them", StrategyLeastLoad)
	}
	if set.Expected < 0 || set.Tolerance < 0 || set.Tolerance > 1 {
		return nil, errors.New("strategy: settings: expected is a number of outbounds, tolerance a share from 0 to 1")
	}
	var err error
	if out.maxRTT, err = timeOf(set.MaxRTT, 0); err != nil {
		return nil, fmt.Errorf("strategy: settings: max_rtt: %w", err)
	}
	for _, text := range set.Baselines {
		d, err := timeOf(text, 0)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("strategy: settings: baselines: %q is not a time, such as 100ms", text)
		}
		out.baselines = append(out.baselines, d)
	}
	for _, c := range set.Costs {
		if c.Match == "" || c.Value < 0 {
			return nil, errors.New("strategy: settings: costs: match is a tag, and value above 0")
		}
		find := regexp.QuoteMeta(c.Match)
		if c.Regexp {
			find = c.Match
		}
		expr, err := regexp.Compile(find)
		if err != nil {
			return nil, fmt.Errorf("strategy: settings: costs: %w", err)
		}
		for _, tag := range out.tags {
			// The first that fits a tag says what it costs.
			at := expr.FindString(tag)
			if _, has := out.costs[tag]; has || at == "" {
				continue
			}
			out.costs[tag] = 1
			if c.Value > 0 {
				out.costs[tag] = c.Value
			} else if n, err := strconv.ParseFloat(number.FindString(at), 64); err == nil {
				out.costs[tag] = n
			}
		}
	}
	return out, nil
}

var number = regexp.MustCompile(`\d+(\.\d+)?`)

// timeOf reads a time as Xray writes it ("1m30s"); empty is what it is by default.
func timeOf(text string, byDefault time.Duration) (time.Duration, error) {
	if text == "" {
		return byDefault, nil
	}
	d, err := time.ParseDuration(text)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%q is not a time, such as 10s or 1m30s", text)
	}
	return d, nil
}

// selected returns the tags of the outbounds that begin with one of these, in the order of
// the file, OutboundDirect first.
func (r *Routing) selected(beginnings []string) []string {
	var tags []string
	begins := func(tag string) bool {
		return slices.ContainsFunc(beginnings, func(b string) bool { return strings.HasPrefix(tag, b) })
	}
	if begins(OutboundDirect) {
		tags = append(tags, OutboundDirect)
	}
	for _, o := range r.Outbounds {
		if begins(o.Tag) {
			tags = append(tags, o.Tag)
		}
	}
	return tags
}

// known is what is known of each outbound: seen, by an observatory (nil for one it does not
// try, or did not yet); rests, whether it did not answer a connection a short while ago;
// and noUDP, whether it refused to carry UDP.
type known struct {
	seen         func(tag string) *sight
	rests, noUDP func(tag string) bool
}

// among returns the outbounds one of which takes the next connection over a network, none
// where none will do.
func (b *balancer) among(network string, of known) []string {
	seen, rests, tags := of.seen, of.rests, b.tags
	if network == "udp" {
		tags = slices.DeleteFunc(slices.Clone(b.udp), of.noUDP)
	}
	var alive, unknown, up []string // up: all but the dead, in their order
	for _, tag := range tags {
		switch s := seen(tag); {
		case s == nil:
			unknown, up = append(unknown, tag), append(up, tag)
		case s.alive:
			alive, up = append(alive, tag), append(up, tag)
		}
	}
	answer := slices.DeleteFunc(slices.Clone(up), rests)
	switch b.Strategy.Type {
	case StrategyLeastPing, StrategyLeastLoad:
		if len(unknown) == len(tags) {
			return answer // nothing was seen yet: any may do
		}
		if a := slices.DeleteFunc(slices.Clone(alive), rests); len(a) > 0 {
			alive = a
		}
		if b.Strategy.Type == StrategyLeastLoad {
			return b.steadiest(alive, seen)
		}
		if len(alive) == 0 {
			return nil
		}
		return []string{slices.MinFunc(alive, func(x, y string) int { return cmp.Compare(seen(x).delay, seen(y).delay) })}
	}
	return answer
}

// pick returns the outbound that takes the next connection, "" where none will do. Without
// a fallback one is tried in any case, unless an observatory chooses and has seen them all
// to be dead: that is what Xray does.
func (b *balancer) pick(network string, of known) string {
	switch tags := b.among(network, of); {
	case len(tags) == 0:
		watched := b.Strategy.Type == StrategyLeastPing || b.Strategy.Type == StrategyLeastLoad
		if b.FallbackTag != "" || watched && slices.ContainsFunc(b.tags, func(tag string) bool { return of.seen(tag) != nil }) {
			return ""
		}
		return b.any()
	case b.Strategy.Type == StrategyRoundRobin:
		return tags[(b.turn.Add(1)-1)%uint64(len(tags))]
	default:
		return tags[rand.IntN(len(tags))]
	}
}

// any returns one of its outbounds, whatever is known of them.
func (b *balancer) any() string { return b.tags[rand.IntN(len(b.tags))] }

// steadiest returns those of the outbounds that StrategyLeastLoad takes.
func (b *balancer) steadiest(tags []string, seen func(tag string) *sight) []string {
	type node struct {
		tag string
		*sight
		costs time.Duration
	}
	var set LeastLoad
	if b.Strategy.Settings != nil {
		set = *b.Strategy.Settings
	}
	var nodes []node
	for _, tag := range tags {
		s := seen(tag)
		if b.maxRTT > 0 && s.delay >= b.maxRTT || set.Tolerance > 0 && s.all > 0 && float64(s.fail)/float64(s.all) > set.Tolerance {
			continue
		}
		cost, has := b.costs[tag]
		if !has {
			cost = 1
		}
		nodes = append(nodes, node{tag, s, time.Duration(float64(s.deviation) * math.Sqrt(cost))})
	}
	slices.SortStableFunc(nodes, func(x, y node) int {
		return cmp.Or(cmp.Compare(x.costs, y.costs), cmp.Compare(x.delay, y.delay), cmp.Compare(x.fail, y.fail), cmp.Compare(y.all, x.all))
	})
	take := min(max(set.Expected, 1), len(nodes))
	if len(b.baselines) > 0 {
		under := 0
		for _, baseline := range b.baselines {
			for under < len(nodes) && nodes[under].costs < baseline {
				under++
			}
			if under >= max(set.Expected, 1) {
				break
			}
		}
		if set.Expected > 0 {
			under = max(under, take)
		}
		take = under
	}
	var out []string
	for _, n := range nodes[:take] {
		out = append(out, n.tag)
	}
	return out
}
