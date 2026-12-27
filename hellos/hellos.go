// SPDX-License-Identifier: AGPL-3.0-or-later

// Package hellos is what is set of how the ways over TLS begin, through a CDN and
// straight to a server: the names that decoys show (package decoy), how far they go
// to a CDN, where a message that goes in two pieces is cut, the CDN's addresses
// tried first, and which forms the first message is sent in, in what order. How it
// is done is in the code; what it is done with changes from one week and one
// network to the next, and comes from where it can be changed: from the user,
// else from the way's server, which its panel tells, for all or for a country,
// a provider or a mobile network alone, else from what comes with Novra
// (initial.json).
package hellos

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The forms the first message is sent in, in Settings.Forms.
const (
	Whole    = "whole"
	Decoy    = "decoy"    // another name is seen in its place (decoy.Client)
	Urgent   = "oob"      // a byte marked urgent in the name (decoy.Urgent)
	Split    = "split"    // the stream cut after its first bytes (decoy.Split)
	Disorder = "disorder" // cut in the name, the second piece ahead of the first (decoy.Disorder)
	Records  = "records"  // in two records of TLS, the first a few bytes (decoy.Records)
	ECH      = "ech"      // the name encrypted
	Pieces   = "pieces"   // in pieces
	Tiny     = "sni"      // in tiny pieces over the name
)

// Forms are all of them, those of a way through a CDN; and Straight those of one
// straight to a server: nobody there says how to encrypt the name for it.
var (
	Forms    = []string{Whole, Decoy, Urgent, Split, Disorder, Records, ECH, Pieces, Tiny}
	Straight = slices.DeleteFunc(slices.Clone(Forms), func(f string) bool { return f == ECH })
)

// Hides reports whether form is one in which the message goes with the name in
// it, sent so that a filter is not to read it: what a way's session is told by
// its "hello" option (Option).
func Hides(form string) bool { return form == Decoy || form == Urgent || InTwo(form) }

// InTwo reports whether form is one in which the message goes in two pieces, one
// after the other. A way over REALITY can begin so too.
func InTwo(form string) bool { return form == Split || form == Disorder || form == Records }

// OfName reports whether form is about the name a way asks for: one that asks for
// none has no use for it.
func OfName(form string) bool {
	return form == Decoy || form == Urgent || form == Disorder || form == ECH || form == Tiny
}

// Settings are what one source sets; what it leaves out the next one does.
type Settings struct {
	// Names are those decoys show, in the order they are tried in.
	Names []string `json:"names,omitempty"`
	// Clean are addresses of the CDN that are tried before the way's own: an
	// IP address, or one with a port.
	Clean []string `json:"clean,omitempty"`
	// TTL is how many routers a decoy goes through; 0, as many as is measured.
	TTL int `json:"ttl,omitempty"`
	// Split is after how many bytes the form of that name cuts the stream, and
	// Record how many bytes of the message the first of the two Records has.
	Split  int `json:"split,omitempty"`
	Record int `json:"record,omitempty"`
	// Forms are the forms used, in the order they are tried in; one that is
	// not among them is not used.
	Forms []string `json:"forms,omitempty"`
}

// Most of each there may be.
const (
	MostNames = 32
	MostClean = 64
	MostTTL   = 64
	// MostSplit is less than the five bytes that say what follows is TLS, and
	// MostRecord less than there is ahead of the name.
	MostSplit  = 4
	MostRecord = 64
	MostBy     = 64
	MostDNS    = 8
)

// name is a host's name, of two labels at least.
var name = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// Validate says what is wrong with s, if anything.
func (s Settings) Validate() error {
	switch {
	case len(s.Names) > MostNames:
		return fmt.Errorf("names: at most %d", MostNames)
	case len(s.Clean) > MostClean:
		return fmt.Errorf("clean: at most %d", MostClean)
	case s.TTL < 0 || s.TTL > MostTTL:
		return fmt.Errorf("ttl: from 1 to %d, or 0 to measure it", MostTTL)
	case s.Split < 0 || s.Split > MostSplit:
		return fmt.Errorf("split: from 1 to %d, or 0 for what is set elsewhere", MostSplit)
	case s.Record < 0 || s.Record > MostRecord:
		return fmt.Errorf("record: from 1 to %d, or 0 for what is set elsewhere", MostRecord)
	}
	for i, n := range s.Names {
		if err := CheckName(n); err != nil {
			return fmt.Errorf("names: %w", err)
		}
		if slices.Contains(s.Names[:i], n) {
			return fmt.Errorf("names: %q twice", n)
		}
	}
	for _, a := range s.Clean {
		if err := CheckAddress(a); err != nil {
			return fmt.Errorf("clean: %w", err)
		}
	}
	for i, f := range s.Forms {
		if !slices.Contains(Forms, f) {
			return fmt.Errorf("forms: %q: there are %s", f, strings.Join(Forms, ", "))
		}
		if slices.Contains(s.Forms[:i], f) {
			return fmt.Errorf("forms: %q twice", f)
		}
	}
	return nil
}

// CheckName says what is wrong with n for a name to show.
func CheckName(n string) error {
	if len(n) > 253 || !name.MatchString(n) {
		return fmt.Errorf("%q is not a host's name", n)
	}
	return nil
}

// CheckAddress says what is wrong with a for an address of the CDN.
func CheckAddress(a string) error {
	host := a
	if h, port, err := net.SplitHostPort(a); err == nil {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%q: the port is from 1 to 65535", a)
		}
		host = h
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return fmt.Errorf("%q is not an IP address, or one with a port", a)
	}
	return nil
}

// Given is what a server gives with its ways: for all, and for the networks By
// names, by the same keys as its reports and hints do: a mobile network's codes
// ("432-11"), a provider's number ("AS58224") or a country's code ("IR").
type Given struct {
	Settings
	By map[string]Settings `json:"by,omitempty"`
	// DNS are the names a server is asked itself under on its DNS way in, without a
	// resolver between: other sites', in the place of the tunnel's own (DNSNames if none
	// are given). They are for the server, and its links say them in that way (Clients).
	DNS []string `json:"dns,omitempty"`
}

// Clients is what of g its clients are given with a way over TLS.
func (g Given) Clients() Given {
	g.DNS = nil
	return g
}

// place is a key of Given.By.
var place = regexp.MustCompile(`^([0-9]{3}-[0-9]{2,3}|AS[1-9][0-9]{0,9}|[A-Z]{2})$`)

// IsPlace reports whether key may name a network a server gives something for: a mobile
// network's codes, a provider's number, or a country's code.
func IsPlace(key string) bool { return place.MatchString(key) }

// Validate says what is wrong with g, if anything.
func (g Given) Validate() error {
	if err := g.Settings.Validate(); err != nil {
		return err
	}
	if err := CheckDNS(g.DNS); err != nil {
		return fmt.Errorf("dns: %w", err)
	}
	if len(g.By) > MostBy {
		return fmt.Errorf("by: at most %d networks", MostBy)
	}
	for k, s := range g.By {
		if !IsPlace(k) {
			return fmt.Errorf("by: %q: want a mobile network's codes (432-11), a provider's number (AS58224) or a country's code (IR)", k)
		}
		if err := s.Validate(); err != nil {
			return fmt.Errorf("by: %s: %w", k, err)
		}
	}
	return nil
}

// CheckDNS says what is wrong with names for a server to be asked itself under, if
// anything.
func CheckDNS(names []string) error {
	if len(names) > MostDNS {
		return fmt.Errorf("at most %d", MostDNS)
	}
	for i, n := range names {
		if err := CheckName(n); err != nil {
			return err
		}
		if slices.Contains(names[:i], n) {
			return fmt.Errorf("%q twice", n)
		}
	}
	return nil
}

// Empty reports whether g sets nothing of how the ways over TLS begin.
func (g Given) Empty() bool {
	return len(g.By) == 0 && len(g.Names) == 0 && len(g.Clean) == 0 && g.TTL == 0 && g.Split == 0 && g.Record == 0 && len(g.Forms) == 0
}

//go:embed initial.json
var initial []byte

// DNSNames are the names that come with Novra for a server to be asked itself under
// (Given.DNS): of sites under which names of no meaning are asked for all day, by every
// device.
var DNSNames = sync.OnceValue(func() []string {
	var s struct {
		DNS []string `json:"dns"`
	}
	if err := json.Unmarshal(initial, &s); err != nil {
		panic(err)
	}
	if err := CheckDNS(s.DNS); err != nil || len(s.DNS) == 0 {
		panic(fmt.Sprint("dns: ", err))
	}
	return s.DNS
})

// Initial is what comes with Novra.
var Initial = sync.OnceValue(func() Settings {
	var s Settings
	if err := json.Unmarshal(initial, &s); err != nil {
		panic(err)
	}
	if err := s.Validate(); err != nil {
		panic(err)
	}
	return s
})

// Source is where a setting comes from.
type Source string

const (
	User    Source = "user"
	Panel   Source = "panel" // the way's server
	Builtin Source = "initial"
)

// Now is what holds for the ways to a server on a network, and where each comes
// from.
type Now struct {
	Settings
	NamesFrom  Source `json:"names_from"`
	TTLFrom    Source `json:"ttl_from"`
	SplitFrom  Source `json:"split_from"`
	RecordFrom Source `json:"record_from"`
	FormsFrom  Source `json:"forms_from"`
	// Clean are the server's alone, for the network first, then for all; the
	// user's own are tried before them.
}

// On is what holds with what the user set, and what the server gives, on a
// network that is known by keys, the nearest first: each setting is the first's
// that has one.
func On(user Settings, g Given, keys []string) Now {
	from := []struct {
		s    Settings
		from Source
	}{{user, User}}
	n := Now{}
	for _, k := range keys {
		if s, ok := g.By[k]; ok {
			from = append(from, struct {
				s    Settings
				from Source
			}{s, Panel})
			n.Clean = append(n.Clean, s.Clean...)
		}
	}
	from = append(from, struct {
		s    Settings
		from Source
	}{g.Settings, Panel}, struct {
		s    Settings
		from Source
	}{Initial(), Builtin})
	n.Clean = append(n.Clean, g.Clean...)
	for _, f := range from {
		if n.NamesFrom == "" && (len(f.s.Names) > 0 || f.from == Builtin) {
			n.Names, n.NamesFrom = f.s.Names, f.from
		}
		if n.TTLFrom == "" && (f.s.TTL > 0 || f.from == Builtin) {
			n.TTL, n.TTLFrom = f.s.TTL, f.from
		}
		if n.SplitFrom == "" && f.s.Split > 0 {
			n.Split, n.SplitFrom = f.s.Split, f.from
		}
		if n.RecordFrom == "" && f.s.Record > 0 {
			n.Record, n.RecordFrom = f.s.Record, f.from
		}
		if n.FormsFrom == "" && (len(f.s.Forms) > 0 || f.from == Builtin) {
			n.Forms, n.FormsFrom = f.s.Forms, f.from
		}
	}
	return n
}

// Option is the "hello" option of a way's session: the form it sends its first
// message in, one that Hides, and what its server gives. Of a server newer than
// this client, what the client does not know is left out as it is read (known).
type Option struct {
	As string `json:"as"`
	Given
}

// UnmarshalJSON reads o.
func (o *Option) UnmarshalJSON(raw []byte) error {
	type plain Option
	var p plain
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	*o = Option(p)
	o.Settings = o.Settings.known()
	for k, s := range o.By {
		if !IsPlace(k) {
			delete(o.By, k)
			continue
		}
		o.By[k] = s.known()
	}
	return nil
}

// known is s without what is none of its kind to this client.
func (s Settings) known() Settings {
	keep := func(list []string, one func(string) bool) []string {
		return slices.DeleteFunc(list, func(v string) bool { return !one(v) })
	}
	s.Names = keep(s.Names, func(n string) bool { return CheckName(n) == nil })
	s.Clean = keep(s.Clean, func(a string) bool { return CheckAddress(a) == nil })
	s.Forms = keep(s.Forms, func(f string) bool { return slices.Contains(Forms, f) })
	number := func(n *int, most int) {
		if *n < 0 || *n > most {
			*n = 0
		}
	}
	number(&s.TTL, MostTTL)
	number(&s.Split, MostSplit)
	number(&s.Record, MostRecord)
	return s
}

// Validate says what is wrong with o, if anything.
func (o Option) Validate() error {
	if !Hides(o.As) {
		return errors.New("as: want " + strings.Join([]string{Decoy, Urgent, Split, Disorder, Records}, ", "))
	}
	return nil
}
