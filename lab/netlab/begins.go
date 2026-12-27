// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// begins is a filter for flows over UDP that begin with given packets, one after the other,
// each written as Xray and AmneziaWG write them: what is fixed in one has to be so, and of
// the rest its size and its kind of letters. (Read here on its own, for a fault of the
// client's reading not to be this one's as well.)
type begins []*regexp.Regexp

// newBegins reads packets with | between them.
func newBegins(s string) (b begins, err error) {
	for _, text := range split1(s, "|") {
		var out strings.Builder
		for rest := strings.TrimSpace(text); rest != ""; {
			m := regexp.MustCompile(`^<(\w+)(?: +([0-9a-fA-Fx-]+))?>\s*`).FindStringSubmatch(rest)
			if m == nil {
				return nil, fmt.Errorf("what is %q?", rest)
			}
			rest = rest[len(m[0]):]
			many := func(kind string) {
				lo, hi, ranges := strings.Cut(m[2], "-")
				if ranges {
					fmt.Fprintf(&out, "%s{%s,%s}", kind, lo, hi)
				} else {
					fmt.Fprintf(&out, "%s{%s}", kind, lo)
				}
			}
			switch m[1] {
			case "b":
				raw, err := hex.DecodeString(strings.TrimPrefix(m[2], "0x"))
				if err != nil {
					return nil, err
				}
				for _, c := range raw {
					fmt.Fprintf(&out, `\x{%x}`, c)
				}
			case "r":
				many(".")
			case "rc":
				many("[a-zA-Z]")
			case "rd":
				many("[0-9]")
			case "t", "c":
				out.WriteString(".{4}")
			case "n":
				out.WriteString(".{8}")
			default:
				return nil, fmt.Errorf("what is %q?", m[0])
			}
		}
		re, err := regexp.Compile("(?s)^" + out.String() + "$")
		if err != nil {
			return nil, err
		}
		b = append(b, re)
	}
	return b, nil
}

func split1(s, by string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, by)
}

// is reports whether a datagram is the packet that comes in place n of a beginning.
func (b begins) is(n int, p []byte) bool {
	if n >= len(b) {
		return false
	}
	runes := make([]rune, len(p)) // a byte is one letter to the expression
	for i, c := range p {
		runes[i] = rune(c)
	}
	return b[n].MatchString(string(runes))
}
