// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/iprodev/novracore/internal/geo"
)

// needs are what the rules ask of the lists, gathered before any is read,
// so that each file is read once.
type needs struct {
	siteTags, ipTags map[string]bool            // tags of the geosite and geoip files
	optionalSite     map[string]bool            // tags a country asks for, if the file has them
	extSite, extIP   map[string]map[string]bool // ext:FILE:TAG, by file
	lists            map[string]bool            // lists, by their canonical names
}

func newNeeds() *needs {
	return &needs{
		siteTags: map[string]bool{}, ipTags: map[string]bool{}, optionalSite: map[string]bool{},
		extSite: map[string]map[string]bool{}, extIP: map[string]map[string]bool{}, lists: map[string]bool{},
	}
}

var (
	tagPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9!._-]*$`)
	attrPattern = regexp.MustCompile(`^!?[a-z0-9][a-z0-9_-]*$`)
)

// splitTag reads "TAG", "TAG@ATTR", "TAG@!ATTR@ATTR".
func splitTag(s string) (tag string, attrs []string, err error) {
	parts := strings.Split(strings.ToLower(s), "@")
	tag, attrs = parts[0], parts[1:]
	if !tagPattern.MatchString(tag) {
		return "", nil, fmt.Errorf("%q is not a list's tag", parts[0])
	}
	for _, a := range attrs {
		if !attrPattern.MatchString(a) {
			return "", nil, fmt.Errorf("%q is not an attribute", "@"+a)
		}
	}
	return tag, attrs, nil
}

// splitExt reads "FILE:TAG" of ext:FILE:TAG.
func splitExt(s string) (file, tag string, attrs []string, err error) {
	i := strings.LastIndexByte(s, ':')
	if i <= 0 {
		return "", "", nil, fmt.Errorf("ext:%s: write ext:FILE:TAG", s)
	}
	tag, attrs, err = splitTag(s[i+1:])
	return s[:i], tag, attrs, err
}

func addTag(m map[string]map[string]bool, file, tag string) {
	if m[file] == nil {
		m[file] = map[string]bool{}
	}
	m[file][tag] = true
}

// domain checks an entry of a rule's names and notes the lists it names.
func (n *needs) domain(entry string) error {
	kind, value, prefixed := strings.Cut(entry, ":")
	if !prefixed {
		_, err := cleanName(entry)
		return err
	}
	switch kind {
	case "full", "domain":
		_, err := cleanName(value)
		return err
	case "keyword":
		if value == "" {
			return errors.New("keyword: is empty")
		}
	case "dotless":
		if value == "" || strings.Contains(value, ".") {
			return fmt.Errorf("dotless:%s: text with no dot in it", value)
		}
	case "regexp":
		if _, err := regexp.Compile(value); err != nil {
			return fmt.Errorf("regexp:%s: %w", value, err)
		}
	case "geosite":
		tag, _, err := splitTag(value)
		if err != nil {
			return fmt.Errorf("geosite:%s: %w", value, err)
		}
		n.siteTags[tag] = true
	case "ext":
		file, tag, _, err := splitExt(value)
		if err != nil {
			return err
		}
		addTag(n.extSite, file, tag)
	default:
		return fmt.Errorf("%q: %s: is not one of full:, domain:, keyword:, regexp:, dotless:, geosite: and ext:", entry, kind)
	}
	return nil
}

// ip checks an entry of a rule's addresses and notes the lists it names.
func (n *needs) ip(entry string) error {
	entry = strings.TrimPrefix(entry, "!")
	kind, value, prefixed := strings.Cut(entry, ":")
	switch {
	case prefixed && kind == "geoip":
		tag, _, err := splitTag(strings.TrimPrefix(value, "!"))
		if err != nil {
			return fmt.Errorf("geoip:%s: %w", value, err)
		}
		if tag != ListPrivate {
			n.ipTags[tag] = true
		}
	case prefixed && kind == "ext":
		file, tag, _, err := splitExt(value)
		if err != nil {
			return err
		}
		addTag(n.extIP, file, tag)
	default:
		if _, ok := parsePrefix(entry); !ok {
			return fmt.Errorf("%q is neither an address nor a prefix", entry)
		}
	}
	return nil
}

// list notes a list a rule or direct names.
func (n *needs) list(name string) {
	name = canonical(name)
	n.lists[name] = true
	if country(name) {
		n.ipTags[name] = true
		for _, tag := range countrySites[name] {
			n.optionalSite[tag] = true
		}
	}
}

// loaded are the lists the rules asked for, read.
type loaded struct {
	sites    map[string][]geo.Domain
	ips      map[string]geo.IPList
	extSites map[string]map[string][]geo.Domain
	extIPs   map[string]map[string]geo.IPList
	lists    map[string]*List
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// load reads what was noted.
func (n *needs) load(c Config, files geo.Files) (*loaded, error) {
	got := &loaded{
		extSites: map[string]map[string][]geo.Domain{}, extIPs: map[string]map[string]geo.IPList{},
		lists: map[string]*List{},
	}
	if len(n.siteTags)+len(n.optionalSite) > 0 {
		data, from, err := files.Read(geo.KindSite)
		if err != nil {
			return nil, fmt.Errorf("geosite: %w", err)
		}
		want := keys(n.siteTags)
		want = append(want, keys(n.optionalSite)...)
		if got.sites, err = geo.Sites(data, want); err != nil {
			return nil, fmt.Errorf("geosite (%s): %w", from, err)
		}
		for _, tag := range keys(n.siteTags) {
			if _, ok := got.sites[tag]; !ok {
				return nil, fmt.Errorf("geosite:%s: the list (%s) has no such tag", tag, from)
			}
		}
	}
	if len(n.ipTags) > 0 {
		data, from, err := files.Read(geo.KindIP)
		if err != nil {
			return nil, fmt.Errorf("geoip: %w", err)
		}
		if got.ips, err = geo.IPs(data, keys(n.ipTags)); err != nil {
			return nil, fmt.Errorf("geoip (%s): %w", from, err)
		}
		for _, tag := range keys(n.ipTags) {
			if _, ok := got.ips[tag]; !ok && !n.lists[tag] {
				return nil, fmt.Errorf("geoip:%s: the list (%s) has no such tag", tag, from)
			}
		}
	}
	for file, tags := range n.extSite {
		data, err := files.ReadExt(file)
		if err != nil {
			return nil, fmt.Errorf("ext:%s: %w", file, err)
		}
		m, err := geo.Sites(data, keys(tags))
		if err != nil {
			return nil, fmt.Errorf("ext:%s: %w", file, err)
		}
		for tag := range tags {
			if _, ok := m[tag]; !ok {
				return nil, fmt.Errorf("ext:%s:%s: the file has no such tag", file, tag)
			}
		}
		got.extSites[file] = m
	}
	for file, tags := range n.extIP {
		data, err := files.ReadExt(file)
		if err != nil {
			return nil, fmt.Errorf("ext:%s: %w", file, err)
		}
		m, err := geo.IPs(data, keys(tags))
		if err != nil {
			return nil, fmt.Errorf("ext:%s: %w", file, err)
		}
		for tag := range tags {
			if _, ok := m[tag]; !ok {
				return nil, fmt.Errorf("ext:%s:%s: the file has no such tag", file, tag)
			}
		}
		got.extIPs[file] = m
	}
	for name := range n.lists {
		switch {
		case country(name):
		case name == ListPrivate:
			l, err := builtinPrivate()
			if err != nil {
				return nil, err
			}
			got.lists[name] = l
		default:
			l, err := LoadList(c.Lists[name])
			if err != nil {
				return nil, fmt.Errorf("list %q: %w", name, err)
			}
			got.lists[name] = l
		}
	}
	return got, nil
}

// filtered returns the entries that have the attributes asked for (and
// not those asked against: "!ATTR").
func filtered(entries []geo.Domain, attrs []string) []geo.Domain {
	if len(attrs) == 0 {
		return entries
	}
	var out []geo.Domain
next:
	for _, e := range entries {
		for _, a := range attrs {
			if not, ok := strings.CutPrefix(a, "!"); ok {
				if e.Has(not) {
					continue next
				}
			} else if !e.Has(a) {
				continue next
			}
		}
		out = append(out, e)
	}
	return out
}

func (got *loaded) addDomain(r *rule, entry string) error {
	kind, value, prefixed := strings.Cut(entry, ":")
	if !prefixed {
		name, _ := cleanName(entry)
		r.names.addFull(name)
		return nil
	}
	var entries []geo.Domain
	switch kind {
	case "full":
		name, _ := cleanName(value)
		r.names.addFull(name)
		return nil
	case "domain":
		name, _ := cleanName(value)
		r.names.addSuffix(name)
		return nil
	case "keyword":
		r.names.keyword = append(r.names.keyword, strings.ToLower(value))
		return nil
	case "dotless":
		r.names.dotless = append(r.names.dotless, strings.ToLower(value))
		return nil
	case "regexp":
		return r.names.add(geo.Domain{Type: geo.Regex, Value: value})
	case "geosite":
		tag, attrs, _ := splitTag(value)
		entries = filtered(got.sites[tag], attrs)
	case "ext":
		file, tag, attrs, _ := splitExt(value)
		entries = filtered(got.extSites[file][tag], attrs)
	}
	for _, e := range entries {
		if err := r.names.add(e); err != nil {
			return fmt.Errorf("%s: %w", entry, err)
		}
	}
	return nil
}

// addPrefixes puts prefixes into a list's spans.
func addPrefixes(l *List, prefixes []netip.Prefix) {
	for _, p := range prefixes {
		s := span{first: p.Addr(), last: lastOf(p)}
		if s.first.Is4() {
			l.v4 = append(l.v4, s)
		} else {
			l.v6 = append(l.v6, s)
		}
	}
}

// addIP puts an entry of a rule's addresses into them.
func (got *loaded) addIP(r *addresses, entry string) error {
	entry, not := strings.CutPrefix(entry, "!")
	kind, value, prefixed := strings.Cut(entry, ":")
	var list geo.IPList
	switch {
	case prefixed && kind == "geoip":
		if in, inverse := strings.CutPrefix(value, "!"); inverse {
			value, not = in, !not
		}
		tag, _, _ := splitTag(value)
		if tag == ListPrivate {
			l, err := builtinPrivate()
			if err != nil {
				return err
			}
			if not {
				r.notAddrs = append(r.notAddrs, l)
			} else {
				r.addrs.v4 = append(r.addrs.v4, l.v4...)
				r.addrs.v6 = append(r.addrs.v6, l.v6...)
			}
			return nil
		}
		list = got.ips[tag]
	case prefixed && kind == "ext":
		file, tag, _, _ := splitExt(value)
		list = got.extIPs[file][tag]
	default:
		p, _ := parsePrefix(entry)
		list = geo.IPList{Prefixes: []netip.Prefix{p}}
	}
	if list.Reverse {
		not = !not
	}
	if not {
		l := &List{}
		addPrefixes(l, list.Prefixes)
		l.v4, l.v6 = merge(l.v4), merge(l.v6)
		r.notAddrs = append(r.notAddrs, l)
		return nil
	}
	addPrefixes(r.addrs, list.Prefixes)
	return nil
}

// addList puts a list's names and addresses into a rule.
func (got *loaded) addList(r *rule, name string) {
	if r.names == nil {
		r.names = &domains{}
	}
	if r.addrs == nil {
		r.addrs = &List{}
	}
	name = canonical(name)
	if country(name) {
		addPrefixes(r.addrs, got.ips[name].Prefixes)
		for _, tld := range topLevelDomains(name) {
			r.names.addSuffix(tld)
		}
		for _, tag := range countrySites[name] {
			for _, e := range got.sites[tag] {
				// A list's entry that cannot be read is left out
				// rather than the country.
				r.names.add(e)
			}
		}
		return
	}
	l := got.lists[name]
	for n := range l.names {
		r.names.addSuffix(n)
	}
	r.addrs.v4 = append(r.addrs.v4, l.v4...)
	r.addrs.v6 = append(r.addrs.v6, l.v6...)
}
