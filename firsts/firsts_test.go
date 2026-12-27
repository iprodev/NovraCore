// SPDX-License-Identifier: AGPL-3.0-or-later

package firsts

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// What people have for Xray and AmneziaWG is read as it is, and makes the packets it says:
// what is random anew each time.
func TestTheLanguage(t *testing.T) {
	for _, c := range []struct {
		text   string
		lo, hi int
		check  func(t *testing.T, b []byte)
	}{
		// The example of Xray's page on FinalMask, and that of AmneziaWG's guide: an answer
		// of the DNS.
		{"<b 0d0a0d0a><t><r 24>", 32, 32, func(t *testing.T, b []byte) {
			if at := time.Unix(int64(binary.BigEndian.Uint32(b[4:])), 0); !bytes.Equal(b[:4], []byte("\r\n\r\n")) || time.Since(at) > 5*time.Second || time.Until(at) > 0 {
				t.Errorf("%x", b)
			}
		}},
		{"<r 2><b 0x8580000100010000000004796162730679616e6465780272750000010001c00c000100010000026d000457fa27d1>", 48, 48, func(t *testing.T, b []byte) {
			if want, _ := hex.DecodeString("8580000100010000000004796162730679616e6465780272750000010001c00c000100010000026d000457fa27d1"); !bytes.Equal(b[2:], want) {
				t.Errorf("%x", b)
			}
		}},
		{"<b 0XfF>", 1, 1, func(t *testing.T, b []byte) {
			if b[0] != 0xff {
				t.Errorf("%x", b)
			}
		}},
		{"<rc 20>", 20, 20, func(t *testing.T, b []byte) {
			if strings.Trim(string(b), letters) != "" {
				t.Errorf("%q", b)
			}
		}},
		{"<rd 3-9>", 3, 9, func(t *testing.T, b []byte) {
			if strings.Trim(string(b), "0123456789") != "" {
				t.Errorf("%q", b)
			}
		}},
		{"<n>", 8, 8, nil},
		{" < b  00 > \n<r 0-4>\t<n >", 9, 13, func(t *testing.T, b []byte) {
			if b[0] != 0 {
				t.Errorf("%x", b)
			}
		}},
		{"<r 1250>", 1250, 1250, nil},
	} {
		p, err := Parse(c.text)
		if err != nil {
			t.Errorf("%s: %v", c.text, err)
			continue
		}
		sizes, seen := map[int]bool{}, map[string]bool{}
		for range 400 {
			b := p.Make()
			if len(b) < c.lo || len(b) > c.hi {
				t.Fatalf("%s: %d bytes", c.text, len(b))
			}
			sizes[len(b)], seen[string(b)] = true, true
			if c.check != nil {
				c.check(t, b)
			}
		}
		if len(sizes) != c.hi-c.lo+1 {
			t.Errorf("%s: %d sizes of %d", c.text, len(sizes), c.hi-c.lo+1)
		}
		if strings.ContainsAny(c.text, "rn") && len(seen) < 300 {
			t.Errorf("%s: %d packets of 400 differ", c.text, len(seen))
		}
	}
	p, _ := Parse("<c><c>")
	one, two := p.Make(), p.Make()
	n := binary.BigEndian.Uint32(one)
	for i, b := range [][]byte{one[4:], two[:4], two[4:]} {
		if got := binary.BigEndian.Uint32(b); got != n+uint32(i)+1 {
			t.Errorf("the counter: %d after %d", got, n)
		}
	}
}

// A text that is wrong is refused, and it is said what is wrong and at which character.
func TestWhereATextIsWrong(t *testing.T) {
	for _, c := range []struct {
		text, what string
		at         int
		is         string
	}{
		{"", WrongEmpty, 1, ""},
		{"  ", WrongEmpty, 1, ""},
		{"<r 0>", WrongEmpty, 1, ""},
		{"<r 0-9>", WrongEmpty, 1, ""},
		{"0d0a", WrongOutside, 1, "0d0a"},
		{"<b 00> و <r 2>", WrongOutside, 8, "و"},
		{"<t><r 24", WrongOpen, 4, "<r 24"},
		{"<t <r 24>", WrongOpen, 1, "<t"},
		{"<b 00><x 4>", WrongPart, 8, "x 4"},
		{"<>", WrongPart, 2, ""},
		{"<B 00>", WrongPart, 2, "B 00"},
		{"<b 0d0a0g>", WrongHex, 9, "g"},
		{"<b 0d0>", WrongHex, 4, "0d0"},
		{"<b 0x>", WrongHex, 4, "0x"},
		{"<b>", WrongHex, 3, ""},
		{"<b 0d 0a>", WrongHex, 6, "0a"},
		{"<r>", WrongCount, 3, ""},
		{"<r ten>", WrongCount, 4, "ten"},
		{"<r 9-3>", WrongCount, 4, "9-3"},
		{"<rc -3>", WrongCount, 5, "-3"},
		{"<rd 3->", WrongCount, 5, "3-"},
		{"<t 4>", WrongMore, 4, "4"},
		{"<r 1251>", WrongLong, 1, "1251"},
		{"<r 1200><n><n><n><n><n><n><n>", WrongLong, 27, "1256"},
		{"<r 99999>", WrongLong, 1, "99999"},
		{"<r 999999>", WrongCount, 4, "999999"},
	} {
		_, err := Parse(c.text)
		var e *Error
		if !errors.As(err, &e) || e.What != c.what || e.At != c.at || e.Is != c.is {
			t.Errorf("%q: %+v, want %s at %d: %q", c.text, err, c.what, c.at, c.is)
			continue
		}
		if s := err.Error(); s == "" || strings.Contains(s, "%!") {
			t.Errorf("%q: %q", c.text, s)
		}
	}
}

// The limits of a server's, and that what is wrong says where.
func TestGiven(t *testing.T) {
	one := func(name string, packets ...string) Beginning {
		if packets == nil {
			packets = []string{"<r 8>"}
		}
		return Beginning{name, packets}
	}
	five := []Beginning{one("a"), one("b"), one("c"), one("d"), one("e")}
	long := "<b " + strings.Repeat("ab", MostBytes) + ">"
	many := map[string][]Beginning{}
	for i := range MostBy + 1 {
		many["AS"+string(rune('1'+i/10))+string(rune('0'+i%10))] = five[:1]
	}
	for name, c := range map[string]struct {
		g    *Given
		want string
	}{
		"none":              {nil, ""},
		"for all":           {&Given{All: five[:4]}, ""},
		"for each":          {&Given{By: map[string][]Beginning{"432-11": five[:2], "AS58224": five[:1], "IR": {one("یاندکس ۲"), one("می‌رود")}}}, ""},
		"five":              {&Given{All: five}, "5 beginnings: 4 at most for a network"},
		"two of a name":     {&Given{All: []Beginning{one("a"), one("A")}}, `beginning 2: there are two named "A"`},
		"no name":           {&Given{By: map[string][]Beginning{"IR": {one("a"), one("")}}}, `IR, beginning 2: "" is not a name: up to 24 letters, digits, spaces, . _ and -`},
		"a name of a line":  {&Given{All: []Beginning{one("a\nb")}}, `beginning 1: "a\nb" is not a name: up to 24 letters, digits, spaces, . _ and -`},
		"no packet":         {&Given{All: []Beginning{{Name: "a"}}}, "beginning 1: 0 packets: from 1 to 3"},
		"four packets":      {&Given{All: []Beginning{one("a", "<n>", "<n>", "<n>", "<n>")}}, "beginning 1: 4 packets: from 1 to 3"},
		"a wrong text":      {&Given{By: map[string][]Beginning{"432-11": {one("a", "<n>", "<n><q>")}}}, `432-11, beginning 1, packet 2, character 5: there is no part "q": b, r, rc, rd, t, c or n`},
		"no network":        {&Given{By: map[string][]Beginning{"iran": five[:1]}}, `"iran": want a mobile network's codes (432-11), a provider's number (AS58224) or a country's code (IR)`},
		"too many networks": {&Given{By: many}, "65 networks: 64 at most"},
		"too much":          {&Given{All: []Beginning{one("a", long, long, long)}, By: map[string][]Beginning{"IR": {one("a", long, long, long), one("b", long)}}}, "17717 bytes in all: 16384 at most"},
	} {
		got := ""
		if err := c.g.Validate(); err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The user's own go first, then what is given for the network by its nearest name, then
// what is given for all.
func TestOn(t *testing.T) {
	a, b, c, d := []Beginning{{Name: "a"}}, []Beginning{{Name: "b"}}, []Beginning{{Name: "c"}}, []Beginning{{Name: "d"}}
	g := &Given{All: a, By: map[string][]Beginning{"432-11": b, "IR": c, "AS1": {}}}
	for _, x := range []struct {
		user []Beginning
		g    *Given
		keys []string
		want []Beginning
	}{
		{d, g, []string{"432-11"}, d}, {nil, g, []string{"432-11", "AS1", "IR"}, b}, {nil, g, []string{"432-35", "AS1", "IR"}, c},
		{nil, g, []string{"DE"}, a}, {nil, g, nil, a}, {nil, &Given{By: g.By}, []string{"DE"}, nil}, {nil, nil, []string{"IR"}, nil}, {d, nil, nil, d},
	} {
		if got := On(x.user, x.g, x.keys); !reflect.DeepEqual(got, x.want) {
			t.Errorf("%v on %v: %v, want %v", x.user, x.keys, got, x.want)
		}
	}
	if Digest(nil) != "" || Digest(a) == Digest(b) || len(Digest(a)) != 12 {
		t.Errorf("digests: %q, %q, %q", Digest(nil), Digest(a), Digest(b))
	}
}

func TestRead(t *testing.T) {
	ready := Read([]Beginning{{"one", []string{"<b 01>", "<b 02><b 03>"}}, {"wrong", []string{"<x>"}}, {"two", []string{"<r 5>"}}})
	if len(ready) != 2 || ready[0].Name != "one" || ready[1].Name != "two" {
		t.Fatalf("%+v", ready)
	}
	if got := ready[0].Make(); !reflect.DeepEqual(got, [][]byte{{1}, {2, 3}}) {
		t.Errorf("%x", got)
	}
}
