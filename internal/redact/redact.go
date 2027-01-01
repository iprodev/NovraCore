// SPDX-License-Identifier: AGPL-3.0-or-later

// Package redact keeps addresses out of logs. A log can be shown to
// someone else, copied into a chat, or read from the device by others;
// in a country that censors, the address of a server or a resolver that
// works is worth hiding, and so are the names of the sites someone
// visits. So every IP address and every host name in what is logged
// (its message, its attributes, the text of its errors) is replaced by a
// short tag: the same for the same address within one run, so that a log
// can still be followed, and different from one run to the next, so that
// a tag says nothing of the address. Nothing turns this off. Addresses
// of this machine itself (127.0.0.1, ::1) and 0.0.0.0 stay as they are:
// they say nothing, and where the engine's own proxy listens is one. So does
// a name that is no server's of anyone's and is there to be seen (Shown).
//
// Of the address of a page what comes after its host is replaced too: whoever has the
// address of a subscription's page, the token in its path among it, has the subscription.
// And of a link that carries a server's keys nothing stays but its kind.
package redact

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"
)

// salt makes this run's tags this run's alone.
var salt = func() []byte {
	b := make([]byte, 16)
	rand.Read(b)
	return b
}()

func tag(kind, s string) string {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(strings.ToLower(s)))
	return kind + "-" + hex.EncodeToString(h.Sum(nil)[:2])
}

// What ends like a host name and is not one: files the engine names in
// what it says.
var notHosts = map[string]bool{
	"json": true, "dat": true, "gz": true, "crt": true, "key": true, "pem": true, "txt": true,
	"log": true, "sock": true, "go": true, "so": true, "apk": true, "conf": true, "yaml": true,
	"yml": true, "toml": true, "tmp": true, "lock": true, "db": true, "sh": true, "exe": true,
	"bin": true, "deb": true, "rpm": true, "zip": true, "new": true, "old": true,
}

// methods are the first words of the control API's methods.
var methods = map[string]bool{
	"engine": true, "profiles": true, "settings": true, "routing": true, "geo": true,
	"scan": true, "events": true, "releases": true, "api": true,
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isName(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '.'
}

// String is s with its addresses and host names replaced by tags.
func String(s string) string {
	if s == "" || !strings.ContainsAny(s, ".:") {
		return s
	}
	return hosts(addrs(pages(s)))
}

// schemes are those after which a host comes.
var schemes = map[string]bool{
	"http": true, "https": true, "ws": true, "wss": true, "tcp": true, "udp": true, "tls": true, "quic": true,
	"socks": true, "socks4": true, "socks5": true, "socks5h": true, "h2": true, "h3": true, "h2c": true, "unix": true,
}

// pages replaces, in each address with a scheme, who is named before its host and what
// comes after it; and all of one whose scheme is not of those a host comes after, a link's.
func pages(s string) string {
	var b strings.Builder
	last := 0
	for from := 0; ; {
		k := strings.Index(s[from:], "://")
		if k < 0 {
			break
		}
		k += from
		from = k + 3
		first := k
		for first > last && (isName(s[first-1]) || s[first-1] == '+') {
			first--
		}
		end := pageEnd(s, from)
		if first == k || end == from {
			continue
		}
		if !schemes[strings.ToLower(s[first:k])] {
			if !tagged(s[from:end], "link") {
				b.WriteString(s[last:from])
				b.WriteString(tag("link", s[from:end]))
				last = end
			}
			from = end
			continue
		}
		host := from
		for host < end && !strings.ContainsRune("/?#", rune(s[host])) {
			host++
		}
		if at := strings.LastIndexByte(s[from:host], '@'); at > 0 && !tagged(s[from:from+at], "user") {
			b.WriteString(s[last:from])
			b.WriteString(tag("user", s[from:from+at]))
			last = from + at
		}
		if t := after(s[host:end]); t != "" {
			b.WriteString(s[last:host])
			b.WriteString(t)
			last = end
		}
		from = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// after is what stands for rest, what comes after the host of an address, from its slash on;
// "" for rest itself, which says nothing.
func after(rest string) string {
	if rest == "" || rest == "/" || tagged(strings.TrimPrefix(rest, "/"), "path") {
		return ""
	}
	return "/" + tag("path", rest)
}

// tagged reports whether s is a tag of the kind: it went through here before.
func tagged(s, kind string) bool {
	hash, ok := strings.CutPrefix(s, kind+"-")
	return ok && len(hash) == 4 && strings.Trim(hash, "0123456789abcdef") == ""
}

// pageEnd is where the address that goes on at i ends: before a space or a quote, what ends
// a sentence there left out.
func pageEnd(s string, i int) int {
	end := i
	for end < len(s) && s[end] > ' ' && !strings.ContainsRune("\"'`<>\\", rune(s[end])) {
		end++
	}
	return i + len(strings.TrimRight(s[i:end], ".,:;!)]}"))
}

// afterWord reports whether a word ends with the colon before i, that no address does:
// turn:203.0.113.7.
func afterWord(s string, i int) bool {
	if i < 2 || s[i-1] != ':' {
		return false
	}
	for k := i - 2; k >= 0 && (isName(s[k]) || s[k] == '_'); k-- {
		if !isHex(s[k]) && s[k] != '.' {
			return true
		}
	}
	return false
}

// addrs replaces IP addresses: runs of hex digits, colons and dots that
// read as one, with a colon or two after them left as they are.
func addrs(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		c := s[i]
		if !(isHex(c) || c == ':' || c == '.') || i > 0 && !afterWord(s, i) && (isName(s[i-1]) && s[i-1] != '.' && !isHex(s[i-1]) || s[i-1] == ':' || s[i-1] == '.') {
			i++
			continue
		}
		j := i
		for j < len(s) && (isHex(s[j]) || s[j] == ':' || s[j] == '.') {
			j++
		}
		// A zone, fe80::1%eth0.
		if j < len(s) && s[j] == '%' {
			k := j + 1
			for k < len(s) && isName(s[k]) && s[k] != '.' {
				k++
			}
			if k > j+1 {
				j = k
			}
		}
		end := j
		// Not inside a longer word: lsa.1.2.3.4x, a1b2::c3g.
		if end < len(s) && isName(s[end]) && s[end] != '.' && s[end] != '-' {
			i = j
			continue
		}
		run := s[i:end]
		// "2606::1: i/o timeout", "1.1.1.1." at a sentence's end.
		trim := strings.TrimRight(run, ":.")
		// An address may end in two colons itself: "2001:db8:1::: i/o timeout".
		if strings.HasPrefix(run[len(trim):], "::") {
			if _, err := netip.ParseAddr(trim + "::"); err == nil {
				trim += "::"
			}
		}
		if a, err := netip.ParseAddr(trim); err == nil && (a.Is4() || strings.Count(trim, ":") >= 2) {
			if !kept(a) {
				b.WriteString(s[last:i])
				b.WriteString(tag("ip", trim))
				last = i + len(trim)
			}
		} else {
			// 1.1.1.1:53, and after a word of such letters: add:1.1.1.1
			at := i
			for part := range strings.SplitSeq(trim, ":") {
				if a, err := netip.ParseAddr(part); err == nil && a.Is4() && !kept(a) {
					b.WriteString(s[last:at])
					b.WriteString(tag("ip", part))
					last = at + len(part)
				}
				at += len(part) + 1
			}
		}
		i = j
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// kept are the addresses that say nothing of anyone: this machine's own
// (where the engine's proxy listens) and none at all.
func kept(a netip.Addr) bool {
	return a.IsLoopback() || a.IsUnspecified()
}

// hosts replaces host names: labels and dots ending in a label of
// letters, not inside a path (geo/geosite.dat) unless the path is a URL's
// (https://host/).
func hosts(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		if !isName(s[i]) || s[i] == '.' || s[i] == '-' || (i > 0 && (isName(s[i-1]) || s[i-1] == '_')) {
			i++
			continue
		}
		j := i
		for j < len(s) && (isName(s[j]) || s[j] == '_') {
			j++
		}
		run := strings.TrimRight(s[i:j], ".-")
		i0 := i
		i = j
		if i0 > 0 && s[i0-1] == '/' && !(i0 > 1 && s[i0-2] == '/') {
			continue
		}
		if !looksLikeHost(run) {
			continue
		}
		b.WriteString(s[last:i0])
		b.WriteString(tag("host", strings.ToLower(run)))
		last = i0 + len(run)
		// What comes after it, or after its port, where it has no scheme.
		rest := last
		if rest < len(s) && s[rest] == ':' {
			for rest++; rest < len(s) && s[rest] >= '0' && s[rest] <= '9'; rest++ {
			}
		}
		if rest < len(s) && s[rest] == '/' {
			end := pageEnd(s, rest)
			if t := after(s[rest:end]); t != "" {
				b.WriteString(s[last:rest])
				b.WriteString(t)
				last = end
			}
			i = max(i, end)
		}
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func looksLikeHost(s string) bool {
	labels := strings.Split(s, ".")
	if len(labels) < 2 || strings.ContainsRune(s, '_') {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
	}
	// The engine's own methods: engine.connect, routing.check.
	if len(labels) == 2 && methods[strings.ToLower(labels[0])] {
		return false
	}
	top := strings.ToLower(labels[len(labels)-1])
	if notHosts[top] || strings.HasPrefix(s, "ip-") || strings.HasPrefix(s, "host-") {
		return false
	}
	if strings.HasPrefix(top, "xn--") {
		return true
	}
	if len(top) < 2 || len(top) > 24 {
		return false
	}
	for k := 0; k < len(top); k++ {
		if top[k] < 'a' || top[k] > 'z' {
			return false
		}
	}
	return true
}

// Shown is a name that stands in a log as it is: one a way shows whoever looks
// in the place of its server's (a decoy's), which says nothing of the server nor
// of what anyone visits, and which one has to know to change it.
type Shown string

// Value is v with its strings redacted: errors and things that say
// themselves (fmt.Stringer) are turned into their redacted text.
func Value(v slog.Value) slog.Value {
	switch v.Kind() {
	case slog.KindString:
		return slog.StringValue(String(v.String()))
	case slog.KindGroup:
		attrs := v.Group()
		out := make([]slog.Attr, len(attrs))
		for i, a := range attrs {
			out[i] = Attr(a)
		}
		return slog.GroupValue(out...)
	case slog.KindLogValuer:
		return Value(v.Resolve())
	case slog.KindAny:
		switch x := v.Any().(type) {
		case Shown:
			return v // and as it is through the next handler that hides names
		case error:
			return slog.StringValue(String(x.Error()))
		case fmt.Stringer:
			return slog.StringValue(String(x.String()))
		case []string:
			out := make([]string, len(x))
			for i, s := range x {
				out[i] = String(s)
			}
			return slog.AnyValue(out)
		case time.Time, time.Duration:
			return v
		default:
			return slog.StringValue(String(fmt.Sprint(x)))
		}
	}
	return v
}

// Attr is a with its value redacted.
func Attr(a slog.Attr) slog.Attr {
	return slog.Attr{Key: a.Key, Value: Value(a.Value)}
}

// Handler passes records on to next with their addresses redacted.
type Handler struct{ next slog.Handler }

// NewHandler wraps next. A handler that redacts already is returned as
// it is.
func NewHandler(next slog.Handler) slog.Handler {
	if h, ok := next.(Handler); ok {
		return h
	}
	return Handler{next: next}
}

func (h Handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h Handler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, String(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(Attr(a))
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = Attr(a)
	}
	return Handler{next: h.next.WithAttrs(out)}
}

func (h Handler) WithGroup(name string) slog.Handler { return Handler{next: h.next.WithGroup(name)} }

// Logger is l whose records are redacted.
func Logger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return nil
	}
	return slog.New(NewHandler(l.Handler()))
}
