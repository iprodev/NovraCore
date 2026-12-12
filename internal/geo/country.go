// SPDX-License-Identifier: AGPL-3.0-or-later

package geo

import (
	"cmp"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
)

// Countries tells the country of an address, by a geoip file's lists of
// countries (its tags of two letters). It keeps them small: some
// hundred thousand blocks take a few megabytes.
type Countries struct {
	v4 []span4 // sorted by from
	v6 []span6
}

type span4 struct {
	from, to uint32
	country  [2]byte
}

type span6 struct {
	from, to [2]uint64
	country  [2]byte
}

// NewCountries reads the countries' lists of a geoip file.
func NewCountries(data []byte) (*Countries, error) {
	tags, err := IPTags(data)
	if err != nil {
		return nil, err
	}
	var want []string
	for _, t := range tags {
		if len(t) == 2 && t[0] >= 'a' && t[0] <= 'z' && t[1] >= 'a' && t[1] <= 'z' {
			want = append(want, t)
		}
	}
	lists, err := IPs(data, want)
	if err != nil {
		return nil, err
	}
	c := &Countries{}
	for tag, l := range lists {
		if l.Reverse {
			continue
		}
		var country [2]byte
		copy(country[:], strings.ToUpper(tag))
		for _, p := range l.Prefixes {
			from, to := p.Addr(), last(p)
			if from.Is4() {
				c.v4 = append(c.v4, span4{from: four(from), to: four(to), country: country})
			} else {
				c.v6 = append(c.v6, span6{from: six(from), to: six(to), country: country})
			}
		}
	}
	slices.SortFunc(c.v4, func(x, y span4) int { return cmp.Compare(x.from, y.from) })
	slices.SortFunc(c.v6, func(x, y span6) int { return compare6(x.from, y.from) })
	c.v4, c.v6 = slices.Clip(c.v4), slices.Clip(c.v6)
	return c, nil
}

func four(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func six(a netip.Addr) [2]uint64 {
	b := a.As16()
	return [2]uint64{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func compare6(x, y [2]uint64) int {
	if c := cmp.Compare(x[0], y[0]); c != 0 {
		return c
	}
	return cmp.Compare(x[1], y[1])
}

// last is the last address of p.
func last(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// nested is how many blocks before an address's place are looked at: a
// block inside another is found before the one around it.
const nested = 16

// Of returns the country of addr in two capital letters, "" where the
// lists do not say.
func (c *Countries) Of(addr netip.Addr) string {
	if c == nil || !addr.IsValid() {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() {
		a := four(addr)
		i, _ := slices.BinarySearchFunc(c.v4, a, func(s span4, a uint32) int {
			if s.from <= a {
				return -1
			}
			return 1
		})
		for j := i - 1; j >= 0 && j >= i-nested; j-- {
			if a <= c.v4[j].to {
				return string(c.v4[j].country[:])
			}
		}
		return ""
	}
	a := six(addr)
	i, _ := slices.BinarySearchFunc(c.v6, a, func(s span6, a [2]uint64) int {
		if compare6(s.from, a) <= 0 {
			return -1
		}
		return 1
	})
	for j := i - 1; j >= 0 && j >= i-nested; j-- {
		if compare6(a, c.v6[j].to) <= 0 {
			return string(c.v6[j].country[:])
		}
	}
	return ""
}
