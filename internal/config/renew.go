// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
)

// A profile's ways come from its servers, and are given again: by the page
// it came from (a subscription), or by a server once connected to it. What
// is the user's of them, which are off and in what order they stand, stays
// (Profile.Renewed).

// Renewal is what the ways of a profile are now.
type Renewal struct {
	// Peer names the server and the user the ways are of (Chain.Peer):
	// the ways of the profile's other servers stay as they are. Empty,
	// they are the whole profile's.
	Peer string
	// Ways are the ways as they are given now, in the giver's order.
	Ways []Chain
	// Works is the digest of the way known to connect: where it is not
	// among those given now, none of these is, and the ways no longer
	// given stay, last and marked so (Chain.Old). "" where none is known.
	Works string
	// Ordered says that the user put the profile's ways in an order of
	// their own, which stays; without it they stand in the giver's.
	Ordered bool
	// Found are the resolvers searches found for the profile's ways over
	// DNS, by the ways' digests: put in a way, they stay in the one that
	// comes in its place.
	Found map[string][]string
}

// Renewed is the profile with its ways as r gives them. A way given now
// that the profile has stays off if it was off, and so does one that comes
// in the place of another of its kind, as at a new address; a new form of a
// kind of way the user turned off altogether comes off too. A server the
// profile has no way to gives it none.
//
// It returns too, by their digests, which way each that is no longer the
// same became: one at the same server given otherwise.
func (p Profile) Renewed(r Renewal) (Profile, map[string]string) {
	type place struct {
		chain  Chain
		digest string
		theirs bool
		given  bool // stands for one of r.Ways
	}
	before := make([]place, len(p.Chains))
	for i, c := range p.Chains {
		before[i] = place{chain: c, digest: c.Digest(), theirs: r.Peer == "" || c.Peer() == r.Peer}
	}
	if !slices.ContainsFunc(before, func(b place) bool { return b.theirs }) {
		return p, nil
	}
	ways := make([]place, len(r.Ways))
	from := make([]int, len(ways)) // whose place each takes, in before
	for i, c := range r.Ways {
		c.Off, c.Old = false, false
		ways[i] = place{chain: c, digest: c.Digest()}
		from[i] = -1
	}
	// The same way; else the same kind of way at the same server, as one
	// whose path or key changed; else the same kind elsewhere.
	became := map[string]string{}
	for k, same := range []func(a, b *place) bool{
		func(a, b *place) bool { return a.digest == b.digest },
		func(a, b *place) bool {
			return a.chain.Stages() == b.chain.Stages() && a.chain.Server() == b.chain.Server()
		},
		func(a, b *place) bool { return a.chain.Stages() == b.chain.Stages() },
	} {
		for i := range ways {
			if from[i] >= 0 {
				continue
			}
			for j := range before {
				if b := &before[j]; b.theirs && !b.given && same(&ways[i], b) {
					from[i], b.given = j, true
					if found := r.Found[b.digest]; k > 0 && len(found) > 0 {
						ways[i].chain = ways[i].chain.withFound(b.chain, found)
						ways[i].digest = ways[i].chain.Digest()
					}
					ways[i].chain.Off = b.chain.Off
					if k == 1 && ways[i].digest != b.digest {
						became[b.digest] = ways[i].digest
					}
					break
				}
			}
		}
	}
	for i := range ways {
		if from[i] >= 0 {
			continue
		}
		had, on := false, false
		for _, b := range before {
			if b.theirs && b.chain.kind() == ways[i].chain.kind() {
				had, on = true, on || !b.chain.Off
			}
		}
		ways[i].chain.Off = had && !on
	}

	var out []Chain
	if r.Ordered {
		out = make([]Chain, 0, len(before)+len(ways))
		at := make([]int, 0, cap(out)) // which of ways each of out is; -1, none
		for j, b := range before {
			switch i := slices.Index(from, j); {
			case i >= 0:
				out, at = append(out, ways[i].chain), append(at, i)
			case !b.theirs:
				out, at = append(out, b.chain), append(at, -1)
			}
		}
		// A new way stands beside the one it is given beside, of its kind;
		// else last.
		for i := range ways {
			if from[i] >= 0 {
				continue
			}
			to := len(out)
			if i > 0 && ways[i-1].chain.kind() == ways[i].chain.kind() {
				to = slices.Index(at, i-1) + 1
			} else if i+1 < len(ways) && from[i+1] >= 0 && ways[i+1].chain.kind() == ways[i].chain.kind() {
				to = slices.Index(at, i+1)
			}
			out, at = slices.Insert(out, to, ways[i].chain), slices.Insert(at, to, i)
		}
	} else {
		// In the places the server's ways had, those of other servers
		// keeping theirs.
		next, last := 0, -1
		for j, b := range before {
			if b.theirs {
				last = j
			}
		}
		put := func(n int) {
			for ; n > 0 && next < len(ways); n-- {
				out = append(out, ways[next].chain)
				next++
			}
		}
		for j, b := range before {
			switch {
			case !b.theirs:
				out = append(out, b.chain)
			case j == last:
				put(len(ways))
			default:
				put(1)
			}
		}
		put(len(ways))
	}
	given := func(digest string) bool {
		return slices.ContainsFunc(ways, func(w place) bool { return w.digest == digest })
	}
	// Turned off all of what is given now, the user has no way but the old
	// ones: they stay too.
	on := slices.ContainsFunc(out, func(c Chain) bool { return !c.Off })
	if keep := r.Works != "" && !given(r.Works); keep || !on {
		for _, b := range before {
			if b.theirs && !given(b.digest) {
				b.chain.Old = true
				out = append(out, b.chain)
			}
		}
	}
	p.Chains = out
	return p, became
}

// withFound is the chain, over DNS, with the resolvers of found that before
// had put in, before its own.
func (c Chain) withFound(before Chain, found []string) Chain {
	resolvers := func(c Chain) (list []string, fields map[string]json.RawMessage) {
		if json.Unmarshal(c.Carrier.Options, &fields) != nil || json.Unmarshal(fields["resolvers"], &list) != nil {
			return nil, nil
		}
		return list, fields
	}
	had, _ := resolvers(before)
	own, fields := resolvers(c)
	if fields == nil {
		return c
	}
	var list []string
	for _, r := range had {
		if slices.Contains(found, r) && !slices.Contains(own, r) {
			list = append(list, r)
		}
	}
	if len(list) == 0 {
		return c
	}
	fields["resolvers"], _ = json.Marshal(append(list, own...))
	c.Carrier.Options, _ = json.Marshal(fields)
	return c
}

// OldLast moves the chains of order that their server no longer gives
// (Chain.Old) to its end, as they were.
func OldLast(chains []Chain, order []int) []int {
	var now, old []int
	for _, i := range order {
		if chains[i].Old {
			old = append(old, i)
		} else {
			now = append(now, i)
		}
	}
	return append(now, old...)
}

// kind is what kind of way the chain is, whatever its form and address: its
// session's type, or its exit's where it has none.
func (c Chain) kind() string {
	if c.Session != nil {
		return c.Session.Type
	}
	return c.Exit.Type
}

// SameWays reports whether two lists of chains are the same ways, in the
// same order, on and off alike.
func SameWays(a, b []Chain) bool {
	return slices.EqualFunc(a, b, func(a, b Chain) bool { return a.Off == b.Off && a.Digest() == b.Digest() })
}

// waysTagSize is the size of a WaysTag.
const waysTagSize = 16

// WaysTag names what the ways of a server are now, for a client to ask
// whether those it has are still they: their order and which are off are
// not part of it, and what their digests leave out is (the keys a CDN
// changes every few hours).
func WaysTag(ways []Chain) []byte {
	sums := make([][sha256.Size]byte, 0, len(ways))
	for _, c := range ways {
		c.Off, c.Old = false, false
		raw, err := json.Marshal(c)
		if err != nil {
			return nil
		}
		sums = append(sums, sha256.Sum256(raw))
	}
	slices.SortFunc(sums, func(a, b [sha256.Size]byte) int { return slices.Compare(a[:], b[:]) })
	h := sha256.New()
	for _, s := range slices.Compact(sums) {
		h.Write(s[:])
	}
	return h.Sum(nil)[:waysTagSize]
}
