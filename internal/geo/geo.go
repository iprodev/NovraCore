// SPDX-License-Identifier: AGPL-3.0-or-later

// Package geo reads lists of names and addresses grouped under tags, in the
// files other programs call geosite.dat and geoip.dat: "cn", "ir",
// "category-ads-all", "google". Routing rules name them as geosite:TAG and
// geoip:TAG.
//
// Lists come with Novra (data/): the names from v2fly's
// domain-list-community (MIT), the addresses of every country from
// ipverse's country-ip-blocks (CC0). Files of the same format, from where
// the user chooses, take their place.
package geo

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// DomainType says how a name in a list fits a name asked for.
type DomainType int

// The types, numbered as the files number them.
const (
	Plain  DomainType = 0 // the text is in the name
	Regex  DomainType = 1 // the name matches the regular expression
	Suffix DomainType = 2 // the name is it, or a name under it
	Full   DomainType = 3 // the name is it
)

// A Domain is one entry of a list of names.
type Domain struct {
	Type  DomainType
	Value string
	// Attrs are the entry's attributes, without "@": "cn", "ads".
	Attrs []string
}

// Has reports whether the entry has an attribute.
func (d Domain) Has(attr string) bool {
	for _, a := range d.Attrs {
		if a == attr {
			return true
		}
	}
	return false
}

// Sites reads the lists of names of the tags in want from a geosite file;
// tags are compared without regard to case. A tag the file does not have
// is not in the result.
func Sites(data []byte, want []string) (map[string][]Domain, error) {
	wanted := map[string]bool{}
	for _, t := range want {
		wanted[strings.ToLower(t)] = true
	}
	out := map[string][]Domain{}
	err := fields(data, func(num, typ int, _ uint64, entry []byte) error {
		if num != 1 || typ != wireBytes {
			return nil
		}
		// The tag comes first in every file seen; it is found wherever
		// it is all the same.
		var tag string
		var domains [][]byte
		if err := fields(entry, func(num, typ int, _ uint64, data []byte) error {
			switch {
			case num == 1 && typ == wireBytes:
				tag = strings.ToLower(string(data))
			case num == 2 && typ == wireBytes:
				domains = append(domains, data)
			}
			return nil
		}); err != nil {
			return err
		}
		if !wanted[tag] {
			return nil
		}
		for _, raw := range domains {
			d, err := readDomain(raw)
			if err != nil {
				return fmt.Errorf("geo: geosite:%s: %w", tag, err)
			}
			out[tag] = append(out[tag], d)
		}
		return nil
	})
	return out, err
}

func readDomain(b []byte) (Domain, error) {
	var d Domain
	err := fields(b, func(num, typ int, v uint64, data []byte) error {
		switch {
		case num == 1 && typ == wireVarint:
			d.Type = DomainType(v)
		case num == 2 && typ == wireBytes:
			d.Value = string(data)
		case num == 3 && typ == wireBytes:
			return fields(data, func(num, typ int, _ uint64, key []byte) error {
				if num == 1 && typ == wireBytes {
					d.Attrs = append(d.Attrs, strings.ToLower(string(key)))
				}
				return nil
			})
		}
		return nil
	})
	switch {
	case err != nil:
	case d.Type < Plain || d.Type > Full:
		err = fmt.Errorf("a name of type %d", d.Type)
	case d.Value == "":
		err = errors.New("an empty name")
	}
	return d, err
}

// SiteTags lists the tags of a geosite file.
func SiteTags(data []byte) ([]string, error) {
	return tags(data)
}

// IPTags lists the tags of a geoip file.
func IPTags(data []byte) ([]string, error) {
	return tags(data)
}

func tags(data []byte) ([]string, error) {
	var out []string
	err := fields(data, func(num, typ int, _ uint64, entry []byte) error {
		if num != 1 || typ != wireBytes {
			return nil
		}
		return fields(entry, func(num, typ int, _ uint64, data []byte) error {
			if num == 1 && typ == wireBytes {
				out = append(out, strings.ToLower(string(data)))
			}
			return nil
		})
	})
	return out, err
}

// An IPList is a list of addresses of a geoip file. Reverse, set by the
// file, means it holds every address not in Prefixes.
type IPList struct {
	Prefixes []netip.Prefix
	Reverse  bool
}

// IPs reads the lists of addresses of the tags in want from a geoip file.
func IPs(data []byte, want []string) (map[string]IPList, error) {
	wanted := map[string]bool{}
	for _, t := range want {
		wanted[strings.ToLower(t)] = true
	}
	out := map[string]IPList{}
	err := fields(data, func(num, typ int, _ uint64, entry []byte) error {
		if num != 1 || typ != wireBytes {
			return nil
		}
		var tag string
		var cidrs [][]byte
		var reverse bool
		if err := fields(entry, func(num, typ int, v uint64, data []byte) error {
			switch {
			case num == 1 && typ == wireBytes:
				tag = strings.ToLower(string(data))
			case num == 2 && typ == wireBytes:
				cidrs = append(cidrs, data)
			case num == 3 && typ == wireVarint:
				reverse = v != 0
			}
			return nil
		}); err != nil {
			return err
		}
		if !wanted[tag] {
			return nil
		}
		l := IPList{Reverse: reverse}
		for _, raw := range cidrs {
			var ip []byte
			var bits uint64
			if err := fields(raw, func(num, typ int, v uint64, data []byte) error {
				switch {
				case num == 1 && typ == wireBytes:
					ip = data
				case num == 2 && typ == wireVarint:
					bits = v
				}
				return nil
			}); err != nil {
				return err
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok || int(bits) > addr.BitLen() {
				return fmt.Errorf("geo: geoip:%s: an address of %d bytes with %d bits", tag, len(ip), bits)
			}
			l.Prefixes = append(l.Prefixes, netip.PrefixFrom(addr.Unmap(), int(bits)).Masked())
		}
		prev := out[tag]
		prev.Prefixes = append(prev.Prefixes, l.Prefixes...)
		prev.Reverse = prev.Reverse || l.Reverse
		out[tag] = prev
		return nil
	})
	return out, err
}

// WriteIPs makes a geoip file of lists, tags in the order given.
func WriteIPs(tags []string, lists map[string][]netip.Prefix) []byte {
	var out []byte
	for _, tag := range tags {
		entry := appendField(nil, 1, []byte(strings.ToUpper(tag)))
		for _, p := range lists[tag] {
			ip := p.Addr().AsSlice()
			cidr := appendField(nil, 1, ip)
			cidr = appendVarintField(cidr, 2, uint64(p.Bits()))
			entry = appendField(entry, 2, cidr)
		}
		out = appendField(out, 1, entry)
	}
	return out
}

// WriteSites makes a geosite file of lists, tags in the order given; for
// tests and for lists of one's own.
func WriteSites(tags []string, lists map[string][]Domain) []byte {
	var out []byte
	for _, tag := range tags {
		entry := appendField(nil, 1, []byte(strings.ToUpper(tag)))
		for _, d := range lists[tag] {
			dom := appendVarintField(nil, 1, uint64(d.Type))
			dom = appendField(dom, 2, []byte(d.Value))
			for _, a := range d.Attrs {
				dom = appendField(dom, 3, appendField(nil, 1, []byte(a)))
			}
			entry = appendField(entry, 2, dom)
		}
		out = appendField(out, 1, entry)
	}
	return out
}
