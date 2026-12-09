// SPDX-License-Identifier: AGPL-3.0-or-later

package scan

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/iprodev/novracore/internal/carrier"
)

// DefaultLimit caps how many addresses one scan may expand to.
const DefaultLimit = 1 << 16

// ErrTooMany is returned when the input expands to more than the limit.
var ErrTooMany = errors.New("scan: too many addresses")

// ParseTargets reads resolver addresses, any number per line, separated by
// spaces or commas: anything carrier.ParseResolver reads, or a CIDR range
// meaning every address in it, as in "192.0.2.0/24" or, for another
// transport than UDP, "tcp://192.0.2.0/24" or "tls://192.0.2.0/24". "#"
// at the start of a word starts a comment. Duplicates are dropped. More
// than limit addresses is an error.
func ParseTargets(r io.Reader, limit int) ([]carrier.Endpoint, error) {
	var out []carrier.Endpoint
	seen := make(map[carrier.Endpoint]bool)
	add := func(e carrier.Endpoint) error {
		if seen[e] {
			return nil
		}
		if len(out) >= limit {
			return fmt.Errorf("%w: more than %d", ErrTooMany, limit)
		}
		seen[e] = true
		out = append(out, e)
		return nil
	}

	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		for _, tok := range strings.FieldsFunc(sc.Text(), func(r rune) bool { return r == ' ' || r == '\t' || r == ',' }) {
			if strings.HasPrefix(tok, "#") {
				break
			}
			if scheme, prefix, ok := parseRange(tok); ok {
				err := expand(prefix.Masked(), limit-len(out), func(a netip.Addr) error {
					return add(carrier.Endpoint{Scheme: scheme, Addr: netip.AddrPortFrom(a, scheme.DefaultPort())})
				})
				if err != nil {
					return nil, err
				}
				continue
			}
			e, err := carrier.ParseResolver(tok)
			if err != nil {
				return nil, fmt.Errorf("scan: line %d: %w", line, err)
			}
			if err := add(e); err != nil {
				return nil, err
			}
		}
	}
	return out, sc.Err()
}

// parseRange recognises a CIDR range with an optional udp, tcp or tls
// scheme in front. An https:// address is always a single resolver, since
// what follows its slash is a path.
func parseRange(tok string) (carrier.Scheme, netip.Prefix, bool) {
	scheme, rest := carrier.SchemeUDP, tok
	if s, after, ok := strings.Cut(tok, "://"); ok {
		scheme, rest = carrier.Scheme(s), after
	}
	switch scheme {
	case carrier.SchemeUDP, carrier.SchemeTCP, carrier.SchemeTLS:
	default:
		return "", netip.Prefix{}, false
	}
	prefix, err := netip.ParsePrefix(rest)
	if err != nil {
		return "", netip.Prefix{}, false
	}
	return scheme, prefix, true
}

// expand calls add for every usable host of p: for IPv4 ranges wider than
// /31 the network and broadcast addresses are skipped.
func expand(p netip.Prefix, room int, add func(netip.Addr) error) error {
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits >= 31 || 1<<hostBits > room+2 {
		return fmt.Errorf("%w: %s is larger than the %d addresses left", ErrTooMany, p, room)
	}
	first, last := p.Addr(), p.Addr()
	for i := 0; i < (1<<hostBits)-1; i++ {
		last = last.Next()
	}
	skipEnds := p.Addr().Is4() && hostBits >= 2
	for a := first; ; a = a.Next() {
		if !(skipEnds && (a == first || a == last)) {
			if err := add(a); err != nil {
				return err
			}
		}
		if a == last {
			return nil
		}
	}
}
