// SPDX-License-Identifier: AGPL-3.0-or-later

// Package firsts is what a way over UDP sends ahead of its own packets, written as text:
// a few packets, for a filter that tells a flow by its first ones to take it for something
// that it lets through. What does so differs from one network to another and from one
// month to the next, and a text can be tried without a new version of anything.
//
// The language is the one people have for this already, that of AmneziaWG's I1 to I5 and of
// Xray's noise of type "exp": parts between < and >, which make up a packet in their order.
//
//	<b HEX>           these bytes; 0x may stand before them
//	<r N>, <r A-B>    so many random bytes
//	<rc N>, <rc A-B>  so many random letters, a-z and A-Z
//	<rd N>, <rd A-B>  so many random digits
//	<t>               the time, in seconds since 1970, in 4 bytes, the highest first
//	<c>               a counter that goes up by one each time, in 4 bytes likewise
//	<n>               8 random bytes
package firsts

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/iprodev/novracore/hellos"
)

const (
	// MostPackets is how many packets a beginning has at most: they are taken from what a
	// network lets a port carry, which is five or so packets where it is least.
	MostPackets = 3
	// MostBytes is how long a packet may be.
	MostBytes = 1250
	// MostHere is how many beginnings there may be for one network.
	MostHere = 4
	// MostGiven bounds the JSON of all that a server gives.
	MostGiven = 16 << 10
	// MostBy is for how many networks a server may give some of their own.
	MostBy = 64
)

// Beginning is what goes first: its packets, one right after another, and its name, for
// people and for reports.
type Beginning struct {
	Name    string   `json:"name"`
	Packets []string `json:"packets"`
}

// Given is what a server gives its clients: for all, and in the place of that for the
// networks By names, by the keys its reports and hints have for them: a mobile network's
// codes ("432-11"), a provider's number ("AS58224") or a country's code ("IR").
type Given struct {
	All []Beginning            `json:"all,omitempty"`
	By  map[string][]Beginning `json:"by,omitempty"`
}

// Empty reports whether nothing is given.
func (g *Given) Empty() bool { return g == nil || len(g.All) == 0 && len(g.By) == 0 }

// On is what holds on a network that goes by keys, the one that names it most nearly
// first: the user's own, else what is given for the first key that something is given for,
// else what is given for all.
func On(user []Beginning, g *Given, keys []string) []Beginning {
	if len(user) > 0 || g == nil {
		return user
	}
	for _, k := range keys {
		if b := g.By[k]; len(b) > 0 {
			return b
		}
	}
	return g.All
}

// Digest tells one list of beginnings from another, "" for none. It says nothing of what
// is in them: reports have it, and what was learned with one list is not held against
// another.
func Digest(list []Beginning) string {
	if len(list) == 0 {
		return ""
	}
	b, _ := json.Marshal(list)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

// What can be wrong with a text (Error.What).
const (
	WrongOutside = "outside" // something that is not between < and >
	WrongOpen    = "open"    // a < with no > after it
	WrongPart    = "part"    // a part there is none of
	WrongHex     = "hex"     // not pairs of hexadecimal digits
	WrongCount   = "count"   // not a number, nor two with - between them
	WrongMore    = "more"    // something behind a part that takes nothing
	WrongEmpty   = "empty"   // nothing at all, or perhaps nothing
	WrongLong    = "long"    // more than MostBytes
	WrongName    = "name"    // not a name (CheckName)
	WrongTwice   = "twice"   // a name that another has
	WrongPackets = "packets" // no packet, or more than MostPackets
	WrongMany    = "many"    // more than MostHere
	WrongPlace   = "place"   // a key of By that names no network
	WrongPlaces  = "places"  // more than MostBy
	WrongSize    = "size"    // more than MostGiven
)

// Error says what is wrong, and where.
type Error struct {
	What string `json:"what"`
	// Place is the key of Given.By it is under.
	Place string `json:"place,omitempty"`
	// Beginning, Packet and At are which of them, and the character of the packet's text,
	// all from 1; 0 where it is not about one.
	Beginning int `json:"beginning,omitempty"`
	Packet    int `json:"packet,omitempty"`
	At        int `json:"at,omitempty"`
	// Is is what is there.
	Is string `json:"is,omitempty"`
}

func (e *Error) Error() string {
	var where []string
	if e.Place != "" && e.What != WrongPlace {
		where = append(where, e.Place)
	}
	if e.Beginning > 0 {
		where = append(where, fmt.Sprintf("beginning %d", e.Beginning))
	}
	if e.Packet > 0 {
		where = append(where, fmt.Sprintf("packet %d", e.Packet))
	}
	if e.At > 0 {
		where = append(where, fmt.Sprintf("character %d", e.At))
	}
	said := map[string]string{
		WrongOutside: "%q is outside of < and >",
		WrongOpen:    "there is no > after %q",
		WrongPart:    "there is no part %q: b, r, rc, rd, t, c or n",
		WrongHex:     "%q is not pairs of hexadecimal digits",
		WrongCount:   "%q is not a number, nor two such as 5-10",
		WrongMore:    "%q is too much: <t>, <c> and <n> take nothing, the others one thing",
		WrongEmpty:   "the packet has nothing in it, or may have nothing",
		WrongLong:    fmt.Sprintf("the packet may have %%s bytes: %d at most", MostBytes),
		WrongName:    "%q is not a name: up to 24 letters, digits, spaces, . _ and -",
		WrongTwice:   "there are two named %q",
		WrongPackets: fmt.Sprintf("%%s packets: from 1 to %d", MostPackets),
		WrongMany:    fmt.Sprintf("%%s beginnings: %d at most for a network", MostHere),
		WrongPlace:   "%q: want a mobile network's codes (432-11), a provider's number (AS58224) or a country's code (IR)",
		WrongPlaces:  fmt.Sprintf("%%s networks: %d at most", MostBy),
		WrongSize:    fmt.Sprintf("%%s bytes in all: %d at most", MostGiven),
	}[e.What]
	if strings.Contains(said, "%") {
		said = fmt.Sprintf(said, e.Is)
	}
	if len(where) == 0 {
		return said
	}
	return strings.Join(where, ", ") + ": " + said
}

// Validate says what is wrong with g, if anything (*Error).
func (g *Given) Validate() error {
	if g == nil {
		return nil
	}
	if len(g.By) > MostBy {
		return &Error{What: WrongPlaces, Is: strconv.Itoa(len(g.By))}
	}
	if err := Check(g.All); err != nil {
		return err
	}
	keys := make([]string, 0, len(g.By))
	for k := range g.By {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !hellos.IsPlace(k) {
			return &Error{What: WrongPlace, Place: k, Is: k}
		}
		if err := Check(g.By[k]); err != nil {
			err.(*Error).Place = k
			return err
		}
	}
	if b, err := json.Marshal(g); err != nil || len(b) > MostGiven {
		return &Error{What: WrongSize, Is: strconv.Itoa(len(b))}
	}
	return nil
}

// name is what a beginning may be called: letters of any language, digits, a space, the
// joiner Persian writes words with, and . _ -, a letter or a digit first.
var name = regexp.MustCompile(`^[\pL\pN][\pL\pM\pN ._\x{200c}-]{0,23}$`)

// CheckName reports whether n is a name a beginning may have.
func CheckName(n string) bool { return name.MatchString(n) && !strings.HasSuffix(n, " ") }

// Check says what is wrong with the beginnings for one network, if anything (*Error).
func Check(list []Beginning) error {
	if len(list) > MostHere {
		return &Error{What: WrongMany, Is: strconv.Itoa(len(list))}
	}
	for i, b := range list {
		if !CheckName(b.Name) {
			return &Error{What: WrongName, Beginning: i + 1, Is: b.Name}
		}
		if slices.ContainsFunc(list[:i], func(o Beginning) bool { return strings.EqualFold(o.Name, b.Name) }) {
			return &Error{What: WrongTwice, Beginning: i + 1, Is: b.Name}
		}
		if len(b.Packets) == 0 || len(b.Packets) > MostPackets {
			return &Error{What: WrongPackets, Beginning: i + 1, Is: strconv.Itoa(len(b.Packets))}
		}
		for k, text := range b.Packets {
			if _, err := Parse(text); err != nil {
				e := err.(*Error)
				e.Beginning, e.Packet = i+1, k+1
				return e
			}
		}
	}
	return nil
}

// Packet is a packet's text, read.
type Packet struct{ parts []part }

// part is a part of a packet: its kind, and what it takes.
type part struct {
	kind   string
	bytes  []byte // of b
	lo, hi int    // how long it is
}

// Parse reads a packet's text; an error is an *Error, and says where it is wrong.
func Parse(text string) (Packet, error) {
	var p Packet
	// at is the number of the character that begins at byte i, from 1.
	at := func(i int) int { return utf8.RuneCountInString(text[:i]) + 1 }
	wrong := func(what string, i int, is string) (Packet, error) {
		return Packet{}, &Error{What: what, At: at(i), Is: short(is)}
	}
	lo, hi := 0, 0
	for i := 0; i < len(text); {
		if rest := strings.TrimLeft(text[i:], " \t\r\n"); len(rest) < len(text)-i {
			i = len(text) - len(rest)
			continue
		}
		if text[i] != '<' {
			outside, _, _ := strings.Cut(text[i:], "<")
			return wrong(WrongOutside, i, strings.TrimSpace(outside))
		}
		inside, _, closed := strings.Cut(text[i+1:], ">")
		if again := strings.IndexByte(inside, '<'); !closed || again >= 0 {
			if again >= 0 {
				inside = inside[:again]
			}
			return wrong(WrongOpen, i, "<"+strings.TrimSpace(inside))
		}
		one, what, k := read(inside)
		if what != "" {
			return wrong(what, i+1+k, strings.TrimSpace(inside[k:]))
		}
		p.parts = append(p.parts, one)
		// A count is bounded, and so are their sums.
		if lo, hi = lo+one.lo, hi+one.hi; hi > MostBytes {
			return wrong(WrongLong, i, strconv.Itoa(hi))
		}
		i += len(inside) + 2
	}
	if lo == 0 {
		return wrong(WrongEmpty, 0, "")
	}
	return p, nil
}

// short is what is said of a text that may be long.
func short(is string) string {
	if utf8.RuneCountInString(is) > 24 {
		return string([]rune(is)[:24]) + "…"
	}
	return is
}

// read reads what is between a < and its >. Where it is wrong, what says how, and at the
// byte of it where.
func read(inside string) (one part, what string, at int) {
	trimmed := strings.TrimLeft(inside, " \t")
	at = len(inside) - len(trimmed)
	kind, rest, _ := strings.Cut(strings.TrimRight(strings.ReplaceAll(trimmed, "\t", " "), " "), " ")
	arg := strings.TrimLeft(rest, " ")
	argAt := at + len(kind) + 1 + len(rest) - len(arg)
	one.kind = kind
	switch kind {
	case "b":
		digits := strings.TrimPrefix(strings.TrimPrefix(arg, "0x"), "0X")
		b, err := hex.DecodeString(digits)
		if err != nil || len(b) == 0 {
			// Where the first is that is no digit; else the whole.
			if k := strings.IndexFunc(digits, func(r rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF", r) }); k >= 0 {
				argAt += len(arg) - len(digits) + k
			}
			return one, WrongHex, min(argAt, len(inside))
		}
		one.bytes, one.lo, one.hi = b, len(b), len(b)
	case "r", "rc", "rd":
		from, to, ranged := strings.Cut(arg, "-")
		if !ranged {
			to = from
		}
		lo, okLo := count(from)
		hi, okHi := count(to)
		if !okLo || !okHi || lo > hi {
			return one, WrongCount, min(argAt, len(inside))
		}
		one.lo, one.hi = lo, hi
	case "t", "c", "n":
		if arg != "" {
			return one, WrongMore, argAt
		}
		if one.lo = 4; kind == "n" {
			one.lo = 8
		}
		one.hi = one.lo
	default:
		return one, WrongPart, at
	}
	return one, "", 0
}

// count reads how many of something a part is to have: digits alone.
func count(s string) (int, bool) {
	if s == "" || len(s) > 5 || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// counter is what <c> gives: how often it was asked for since the program started.
var counter atomic.Uint32

const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

// Make makes the packet, anew each time.
func (p Packet) Make() []byte {
	var out []byte
	for _, one := range p.parts {
		n := one.lo + below(one.hi-one.lo+1)
		switch one.kind {
		case "b":
			out = append(out, one.bytes...)
		case "t":
			out = binary.BigEndian.AppendUint32(out, uint32(time.Now().Unix()))
		case "c":
			out = binary.BigEndian.AppendUint32(out, counter.Add(1))
		case "rc":
			out = drawn(out, n, letters)
		case "rd":
			out = drawn(out, n, "0123456789")
		default: // r and n
			b := make([]byte, n)
			rand.Read(b)
			out = append(out, b...)
		}
	}
	return out
}

func drawn(out []byte, n int, from string) []byte {
	for range n {
		out = append(out, from[below(len(from))])
	}
	return out
}

// below draws a number from 0 up to, and without, n.
func below(n int) int {
	if n <= 1 {
		return 0
	}
	k, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return int(k.Int64())
}

// Ready is a beginning that was read, to be sent.
type Ready struct {
	Name    string
	packets []Packet
}

// Read reads beginnings, without those that are wrong.
func Read(list []Beginning) []Ready {
	var out []Ready
	for _, b := range list {
		if Check([]Beginning{b}) != nil {
			continue
		}
		r := Ready{Name: b.Name}
		for _, text := range b.Packets {
			p, _ := Parse(text)
			r.packets = append(r.packets, p)
		}
		out = append(out, r)
	}
	return out
}

// Make makes its packets, anew each time.
func (r Ready) Make() [][]byte {
	out := make([][]byte, len(r.packets))
	for i, p := range r.packets {
		out[i] = p.Make()
	}
	return out
}
