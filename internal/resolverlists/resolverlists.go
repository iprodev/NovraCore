// SPDX-License-Identifier: AGPL-3.0-or-later

// Package resolverlists holds the lists of public resolvers that come with
// Novra: those inside Iran, and those of the large operators. A search for
// resolvers takes candidates from them (discover); the DNS carrier tells
// by the first which resolvers are inside the country (carrier).
package resolverlists

import (
	"bufio"
	"bytes"
	"embed"
	"net/netip"
	"strings"
	"sync"
)

//go:embed lists/*.txt
var files embed.FS

// Read returns the list called name ("iran", "global") as written.
func Read(name string) ([]byte, error) {
	return files.ReadFile("lists/" + name + ".txt")
}

var (
	iranOnce sync.Once
	iran     map[netip.Addr]bool
)

// InIran reports whether a is the address of a resolver of the list of
// those inside Iran, in any of its forms.
func InIran(a netip.Addr) bool {
	iranOnce.Do(func() {
		iran = map[netip.Addr]bool{}
		raw, err := Read("iran")
		if err != nil {
			return
		}
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			line, _, _ := strings.Cut(sc.Text(), "#")
			for _, f := range strings.Fields(line) {
				if addr, ok := addrOf(f); ok {
					iran[addr] = true
				}
			}
		}
	})
	return iran[a.Unmap()]
}

// addrOf is the address of an entry: an address, address:port, or
// scheme://address[:port][/path], with an optional name before "#".
func addrOf(f string) (netip.Addr, bool) {
	if _, rest, ok := strings.Cut(f, "://"); ok {
		f = rest
	}
	if i := strings.IndexByte(f, '/'); i >= 0 {
		f = f[:i]
	}
	if _, a, ok := strings.Cut(f, "#"); ok {
		f = a
	}
	if ap, err := netip.ParseAddrPort(f); err == nil {
		return ap.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(strings.Trim(f, "[]")); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}
