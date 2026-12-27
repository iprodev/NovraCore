// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
)

// The lists that come with Novra, besides those of the countries, which are
// named by their ISO 3166 codes ("ir", "cn", "ru").
const (
	// ListIran is the old name of Iran's list, "ir"; it is still read.
	ListIran = "iran"
	// ListPrivate holds the destinations that are not on the internet
	// at all: this device, the local network, and the names that are
	// only known there.
	ListPrivate = "private"
)

// privateList is written out here because it does not change: the address
// blocks are set aside by RFC 1122, 1918, 3927, 4193, 4291 and 6598, the
// names by RFC 6761, 6762 and 8375.
const privateList = `
localhost
local
home.arpa
0.0.0.0/8
10.0.0.0/8
100.64.0.0/10
127.0.0.0/8
169.254.0.0/16
172.16.0.0/12
192.168.0.0/16
::1/128
fc00::/7
fe80::/10
`

// maxListSize is the largest list file that is read. The list of a whole
// country is some tens of kilobytes.
const maxListSize = 16 << 20

// A List is a set of destinations: names, each standing for itself and
// every name under it, and addresses.
type List struct {
	names  map[string]struct{}
	v4, v6 []span
}

// span is a run of addresses, both ends included.
type span struct{ first, last netip.Addr }

var builtinPrivate = sync.OnceValues(func() (*List, error) { return ParseList(strings.NewReader(privateList)) })

// canonical returns the name a list is known by: "iran" is "ir".
func canonical(name string) string {
	if name == ListIran {
		return "ir"
	}
	return name
}

// country reports whether name, as canonical returns it, is a country's
// list.
func country(name string) bool {
	_, ok := countryDomains[name]
	return ok
}

// topLevelDomains returns a country's top-level domains.
func topLevelDomains(code string) []string { return countryDomains[code] }

// Builtin reports whether name is a list that comes with Novra: a
// country's code, "private", or "iran".
func Builtin(name string) bool {
	name = canonical(name)
	return name == ListPrivate || country(name)
}

// Countries returns the codes of the countries a list comes with Novra
// for, in order.
func Countries() []string {
	out := make([]string, 0, len(countryDomains))
	for code := range countryDomains {
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

// LoadList reads the list in the file at path.
func LoadList(path string) (*List, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > maxListSize {
		return nil, fmt.Errorf("%s: larger than %d MiB", path, maxListSize>>20)
	}
	l, err := ParseList(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

// ParseList reads a list: one entry on a line, a name, an address or a
// prefix; empty lines and what follows a "#" are skipped. A name may be
// written with a leading "." or "*.", which changes nothing.
func ParseList(r io.Reader) (*List, error) {
	l := &List{names: make(map[string]struct{})}
	scan := bufio.NewScanner(io.LimitReader(r, maxListSize+1))
	for line := 1; scan.Scan(); line++ {
		entry := scan.Text()
		if i := strings.IndexByte(entry, '#'); i >= 0 {
			entry = entry[:i]
		}
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		if err := l.add(entry); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	l.v4, l.v6 = merge(l.v4), merge(l.v6)
	return l, nil
}

// add puts one entry into the list. The spans are merged afterwards.
func (l *List) add(entry string) error {
	if prefix, ok := parsePrefix(entry); ok {
		s := span{first: prefix.Addr(), last: lastOf(prefix)}
		if s.first.Is4() {
			l.v4 = append(l.v4, s)
		} else {
			l.v6 = append(l.v6, s)
		}
		return nil
	}
	name, err := cleanName(entry)
	if err != nil {
		return err
	}
	l.names[name] = struct{}{}
	return nil
}

// parsePrefix reads an address or a prefix. An address inside a prefix is
// taken for the prefix it is in: 10.1.2.3/8 is 10.0.0.0/8.
func parsePrefix(s string) (netip.Prefix, bool) {
	if addr, err := netip.ParseAddr(s); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	if addr := prefix.Addr(); addr.Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, false
		}
		prefix = netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), true
}

// lastOf returns the last address of a prefix.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	last, _ := netip.AddrFromSlice(b)
	return last
}

// merge sorts spans and joins those that overlap or touch.
func merge(spans []span) []span {
	if len(spans) == 0 {
		return nil
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].first.Less(spans[j].first) })
	out := spans[:1]
	for _, s := range spans[1:] {
		top := &out[len(out)-1]
		if next := top.last.Next(); !next.IsValid() || !next.Less(s.first) {
			// s begins inside top, or right after it; or top
			// runs to the last address there is.
			if top.last.Less(s.last) {
				top.last = s.last
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// cleanName brings a name into the form names are compared in: lower case,
// without the dots around it. Names are compared as they are sent, which
// for internationalised names is their xn-- form.
func cleanName(s string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(s, "*"), "."), "."))
	if name == "" || len(name) > 253 {
		return "", fmt.Errorf("%q is neither a name nor an address", s)
	}
	labels := strings.Split(name, ".")
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		// No name ends in a number; an address that was mistyped does.
		return "", fmt.Errorf("%q is neither a name nor an address", s)
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%q is neither a name nor an address", s)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			case c >= 0x80:
				return "", fmt.Errorf("%q: write an internationalised name in its xn-- form", s)
			default:
				return "", fmt.Errorf("%q is neither a name nor an address", s)
			}
		}
	}
	return name, nil
}

// HasName reports whether the list holds name or a name it is under. The
// name is in lower case and has no dot at its end.
func (l *List) HasName(name string) bool {
	if len(l.names) == 0 {
		return false
	}
	for {
		if _, ok := l.names[name]; ok {
			return true
		}
		dot := strings.IndexByte(name, '.')
		if dot < 0 {
			return false
		}
		name = name[dot+1:]
	}
}

// HasAddr reports whether the list holds addr.
func (l *List) HasAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return l.hasRun(span{addr, addr})
}

// hasRun reports whether the list holds every address of a run.
func (l *List) hasRun(run span) bool {
	spans := l.v6
	if run.first.Is4() {
		spans = l.v4
	}
	// The first span that ends where the run does or after it is the only one
	// that can hold it.
	i := sort.Search(len(spans), func(i int) bool { return !spans[i].last.Less(run.last) })
	return i < len(spans) && !run.first.Less(spans[i].first)
}

// Size returns how many names and how many runs of addresses the list
// holds.
func (l *List) Size() (names, spans int) {
	return len(l.names), len(l.v4) + len(l.v6)
}
