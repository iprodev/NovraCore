// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// A short link holds the same profile as any link, packed closer: for what a person copies,
// and for a QR code, which is read the sooner the less there is in it. Everything else, a
// subscription's page and what a server gives a client that is connected, keeps to the
// packing every version reads (EncodeLink).
//
// What it holds, in base64url as in any link, is
//
//	6, a DEFLATE stream, bytes, and the CRC-32 of all that in four bytes
//
// The stream is of a text that is close to the profile's JSON, and has shortSample for its
// dictionary, so that what is in that costs next to nothing. The bytes are those of what the
// JSON has as text though it is bytes: keys, pins, secrets and addresses, which do not
// compress. In the text a character below the space stands for the next of them:
//
//	1 n   n bytes, as hexadecimal
//	2 n   n bytes, as base64 with padding; 3 n without; 4 n without, as in addresses
//	5     four bytes, an IPv4 address
//	6 n   the n-th of these so far, counted from 0, once more
//
// The text's first line is an array of strings: the profile's name, before it its ID, and
// before that whatever the ways have often (the server's key, the user's, the server's
// address), to be written as bytes once and in the same place in every link. Each line after
// it is a way:
//
//	{…}     the options of its session, and what else there is to the chain (shortWay)
//	+{…}    the way before it but for these options, null for one that it has not
//	n+{…}   the same of the n-th way before it
//
// So a way is there once, and its other forms are what differs in them. A way or an option
// that is not in the sample is written as it is.
const shortLink = 6

// The number of a packing after this one is to be 14, 22, 30 or so on: a DEFLATE stream
// that begins with one of these, or with 6, begins with a block of the type there is none of
// (RFC 1951, 3.2.3). So a link of before is never taken for a short one.
func isShort(packed []byte) bool { return len(packed) > 0 && packed[0]&6 == 6 }

// What stands in the text for bytes.
const (
	shortHex byte = iota + 1
	shortBase64
	shortBare
	shortURL
	shortIPv4
	shortAgain
)

// base64s are the ways base64 is written in a profile.
var base64s = map[byte]*base64.Encoding{
	shortBase64: base64.StdEncoding, shortBare: base64.RawStdEncoding, shortURL: base64.RawURLEncoding,
}

// shortLeast is of how many bytes a text is written as bytes at least.
const shortLeast = 6

// errNotShort is why a profile is not packed closer.
var errNotShort = errors.New("config: the profile cannot be packed closer")

// EncodeShortLink is EncodeLink with the profile packed closer: about half as long, for a
// server with many ways. Versions before v0.89 do not read it. A profile that cannot be packed
// so (none is known), or is longer for it, has the link of EncodeLink.
func EncodeShortLink(p Profile) (string, error) {
	link, err := EncodeLink(p)
	if err != nil {
		return "", err
	}
	// It is to give what the link gives, to the letter: a way is remembered by its digest.
	given, err := DecodeLink(link)
	if err != nil {
		return "", err
	}
	packed, err := packShort(given)
	if err != nil {
		return link, nil
	}
	short := LinkScheme + base64.RawURLEncoding.EncodeToString(packed)
	if len(short) > len(link) {
		return link, nil // what it has as bytes repeats itself
	}
	if got, err := DecodeLink(short); err != nil || !reflect.DeepEqual(got, given) {
		return link, nil
	}
	return short, nil
}

// shortWay is a chain as a short link has it: the options of its session, and what else
// there is to the chain under names that begin with a slash: "/exit" and "/carrier" where
// they are not the usual ones, "/via", "/wire", and "/off" of a way the user turned off.
type shortWay map[string]json.RawMessage

const (
	usualExit    = `{"type":"relay"}`
	usualCarrier = `{"type":"direct"}`
)

// shortWayOf is chain c as a short link has it.
func shortWayOf(c Chain) (shortWay, error) {
	w := shortWay{}
	if c.Session != nil {
		if err := json.Unmarshal(c.Session.Options, &w); err != nil {
			return nil, err
		}
		for k := range w {
			if strings.HasPrefix(k, "/") {
				return nil, errNotShort
			}
		}
	}
	if string(c.Exit.Options) != usualExit {
		w["/exit"] = c.Exit.Options
	}
	if string(c.Carrier.Options) != usualCarrier {
		w["/carrier"] = c.Carrier.Options
	}
	if c.Wire != nil {
		w["/wire"] = c.Wire.Options
	}
	if len(c.Via) > 0 {
		var via [][]byte
		for _, s := range c.Via {
			via = append(via, s.Options)
		}
		w["/via"] = slices.Concat([]byte("["), bytes.Join(via, []byte(",")), []byte("]"))
	}
	if c.Off {
		w["/off"] = json.RawMessage("true")
	}
	return w, nil
}

// object is the JSON of those of w that are its session's, or of all of them, by name.
func (w shortWay) object(all bool) []byte {
	b := []byte("{")
	for _, k := range slices.Sorted(maps.Keys(w)) {
		if !all && strings.HasPrefix(k, "/") {
			continue
		}
		if len(b) > 1 {
			b = append(b, ',')
		}
		name, _ := json.Marshal(k)
		b = append(append(append(b, name...), ':'), w[k]...)
	}
	return append(b, '}')
}

// chain is the JSON of the chain.
func (w shortWay) chain() []byte {
	or := func(k, usual string) []byte {
		if v, ok := w[k]; ok {
			return v
		}
		return []byte(usual)
	}
	b := slices.Concat([]byte(`{"exit":`), or("/exit", usualExit))
	if v, ok := w["/via"]; ok {
		b = append(append(b, `,"via":`...), v...)
	}
	if s := w.object(false); len(s) > len("{}") {
		b = append(append(b, `,"session":`...), s...)
	}
	if v, ok := w["/wire"]; ok {
		b = append(append(b, `,"wire":`...), v...)
	}
	b = append(append(b, `,"carrier":`...), or("/carrier", usualCarrier)...)
	if v, ok := w["/off"]; ok {
		b = append(append(b, `,"off":`...), v...)
	}
	return append(b, '}')
}

// but is what is to be changed of w for next, null for what next has not; nil if that cannot
// be said so, as next has a null of its own.
func (w shortWay) but(next shortWay) shortWay {
	d := shortWay{}
	for k, v := range next {
		if was, ok := w[k]; ok && bytes.Equal(was, v) {
			continue
		}
		if string(v) == "null" {
			return nil
		}
		d[k] = v
	}
	for k := range w {
		if _, ok := next[k]; !ok {
			d[k] = json.RawMessage("null")
		}
	}
	return d
}

// with is w changed by d.
func (w shortWay) with(d shortWay) shortWay {
	next := maps.Clone(w)
	for k, v := range d {
		if string(v) == "null" {
			delete(next, k)
		} else {
			next[k] = v
		}
	}
	return next
}

// shortBack is how many ways back one is looked for that a way differs little from.
const shortBack = 64

// shortText is the text of p in a short link, before its bytes are taken out.
func shortText(p Profile) ([]string, error) {
	first, err := json.Marshal(append(shortOften(p), p.ID, p.Name))
	if err != nil {
		return nil, err
	}
	lines := []string{string(first)}
	var ways []shortWay
	for i, c := range p.Chains {
		w, err := shortWayOf(c)
		if err != nil {
			return nil, err
		}
		line := string(w.object(true))
		// Another form of a way differs from it in few of its options.
		least := len(w)/2 + 1
		for back := 1; back <= min(i, shortBack); back++ {
			d := ways[i-back].but(w)
			if d == nil || len(d) >= least {
				continue
			}
			least = len(d)
			line = "+" + string(d.object(true))
			if back > 1 {
				line = strconv.Itoa(back) + line
			}
		}
		lines, ways = append(lines, line), append(ways, w)
	}
	return lines, nil
}

// shortOften are what the ways of p have often: the server's key, the user's, and the
// address most ways are at; none for a profile without a server's.
func shortOften(p Profile) []string {
	var often []string
	at := map[string]int{}
	for _, c := range p.Chains {
		var o struct {
			Server    string `json:"server"`
			ServerKey string `json:"server_key"`
			UserKey   string `json:"user_key"`
		}
		if c.Session == nil || json.Unmarshal(c.Session.Options, &o) != nil {
			continue
		}
		if often == nil && o.ServerKey != "" {
			often = []string{o.ServerKey, o.UserKey}
		}
		if a, err := netip.ParseAddr(hostOf(o.Server)); err == nil && a.Is4() {
			at[a.String()]++
		}
	}
	if often == nil {
		return nil
	}
	most := ""
	for _, a := range slices.Sorted(maps.Keys(at)) {
		if at[a] > at[most] {
			most = a
		}
	}
	return append(often, most)
}

// shortBytes takes out of a text what is written there in place of bytes.
type shortBytes struct {
	text, bytes []byte
	said        map[string]int
}

// say writes s, of which b are the bytes, in place of itself.
func (t *shortBytes) say(kind byte, s string, b []byte) {
	if n, ok := t.said[s]; ok && n < 256 {
		t.text = append(t.text, shortAgain, byte(n))
		return
	}
	t.said[s] = len(t.said)
	if t.text = append(t.text, kind); kind != shortIPv4 {
		t.text = append(t.text, byte(len(b)))
	}
	t.bytes = append(t.bytes, b...)
}

// add adds s to the text, what of it is bytes taken out.
func (t *shortBytes) add(s string) {
	word := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	for i := 0; i < len(s); {
		if !word(s[i]) || i > 0 && word(s[i-1]) {
			t.text = append(t.text, s[i])
			i++
			continue
		}
		// The first letter or digit of some.
		if n := lengthOf(s[i:], "0123456789abcdef"); n >= 2*shortLeast && n%2 == 0 && n <= 2*255 && (i+n == len(s) || !word(s[i+n])) {
			b, _ := hex.DecodeString(s[i : i+n])
			t.say(shortHex, s[i:i+n], b)
			i += n
			continue
		}
		if n := lengthOf(s[i:], "0123456789."); n >= len("0.0.0.0") && (i+n == len(s) || !word(s[i+n])) {
			if a, err := netip.ParseAddr(s[i : i+n]); err == nil && a.Is4() && a.String() == s[i:i+n] && !strings.Contains(shortSample, s[i:i+n]) {
				t.say(shortIPv4, s[i:i+n], a.AsSlice())
				i += n
				continue
			}
		}
		if i > 0 && s[i-1] == '"' {
			if n := t.base64(s[i:]); n > 0 {
				i += n
				continue
			}
		}
		t.text = append(t.text, s[i])
		i++
	}
}

// lengthOf is how many characters s begins with that are among these.
func lengthOf(s, these string) int {
	return len(s) - len(strings.TrimLeft(s, these))
}

// base64 takes out the string that s begins with, up to its quotation mark, if it is
// base64: it returns its length then, else 0. A word is not to be taken for that, and has not
// both large letters and small.
func (t *shortBytes) base64(s string) int {
	s, rest, ok := strings.Cut(s, `"`)
	if !ok || len(s) < 16 || strings.HasPrefix(rest, ":") || strings.ToLower(s) == s || strings.ToUpper(s) == s {
		return 0
	}
	for _, kind := range []byte{shortBase64, shortBare, shortURL} {
		b, err := base64s[kind].DecodeString(s)
		if err != nil || base64s[kind].EncodeToString(b) != s {
			continue
		}
		// Of many bytes, so many at a time: 255 are 340 characters, without padding.
		for ; len(b) > 255; b = b[255:] {
			bare := kind
			if kind == shortBase64 {
				bare = shortBare
			}
			t.say(bare, base64s[bare].EncodeToString(b[:255]), b[:255])
		}
		t.say(kind, base64s[kind].EncodeToString(b), b)
		return len(s)
	}
	return 0
}

// packShort packs p for a short link.
func packShort(p Profile) ([]byte, error) {
	lines, err := shortText(p)
	if err != nil {
		return nil, err
	}
	t := shortBytes{said: map[string]int{}}
	t.add(strings.Join(lines, "\n"))
	b := bytes.NewBuffer([]byte{shortLink})
	w, err := flate.NewWriterDict(b, flate.BestCompression, []byte(shortSample))
	if err != nil {
		return nil, err
	}
	w.Write(t.text)
	if err := w.Close(); err != nil {
		return nil, err
	}
	b.Write(t.bytes)
	return binary.BigEndian.AppendUint32(b.Bytes(), crc32.ChecksumIEEE(b.Bytes())), nil
}

// unpackShort gives the JSON of the profile in what a short link holds. No more than
// MaxLinkProfileSize is made of it at any step.
func unpackShort(packed []byte) ([]byte, error) {
	if packed[0] != shortLink {
		return nil, fmt.Errorf("it is packed in a way (%d) that this version does not know: a newer one is needed", packed[0])
	}
	n := len(packed) - crc32.Size
	if n < 2 || binary.BigEndian.Uint32(packed[n:]) != crc32.ChecksumIEEE(packed[:n]) {
		return nil, errors.New("it is not whole, or was changed on the way")
	}
	left := bytes.NewReader(packed[1:n])
	r := flate.NewReaderDict(left, []byte(shortSample))
	defer r.Close()
	text, err := io.ReadAll(io.LimitReader(r, MaxLinkProfileSize+1))
	if err != nil {
		return nil, err
	}
	if len(text) > MaxLinkProfileSize {
		return nil, errTooLarge
	}
	said, err := io.ReadAll(left)
	if err != nil {
		return nil, err
	}
	if text, err = shortSaid(text, said); err != nil {
		return nil, err
	}
	first, rest, _ := bytes.Cut(text, []byte("\n"))
	var named []string
	if err := json.Unmarshal(first, &named); err != nil {
		return nil, err
	}
	if len(named) < 2 {
		return nil, errors.New("it does not name the profile")
	}
	id, _ := json.Marshal(named[len(named)-2])
	name, _ := json.Marshal(named[len(named)-1])
	out := fmt.Appendf(nil, `{"schema":%d,"id":%s,"name":%s,"chains":[`, SchemaVersion, id, name)
	var ways []shortWay
	for line := range bytes.SplitSeq(rest, []byte("\n")) {
		var w shortWay
		back, object, again := bytes.Cut(line, []byte("+"))
		if again = again && lengthOf(string(back), "0123456789") == len(back); !again {
			object = line
		}
		if err := json.Unmarshal(object, &w); err != nil {
			return nil, err
		}
		if w == nil {
			return nil, errors.New("a way is null")
		}
		for k := range w {
			if strings.HasPrefix(k, "/") && !slices.Contains([]string{"/exit", "/via", "/wire", "/carrier", "/off"}, k) {
				return nil, fmt.Errorf("a way has %q", k)
			}
		}
		if again {
			n := 1
			if len(back) > 0 {
				n, _ = strconv.Atoi(string(back))
			}
			if n < 1 || n > len(ways) {
				return nil, errors.New("a way is as one that is not there")
			}
			w = ways[len(ways)-n].with(w)
		}
		if len(ways) > 0 {
			out = append(out, ',')
		}
		if out = append(out, w.chain()...); len(out) > MaxLinkProfileSize {
			return nil, errTooLarge
		}
		ways = append(ways, w)
	}
	if out = append(out, "]}"...); len(out) > MaxLinkProfileSize {
		return nil, errTooLarge
	}
	return out, nil
}

// shortSaid is text with the bytes in it again, as they were written: all of them.
func shortSaid(text, said []byte) ([]byte, error) {
	var out []byte
	var before []string
	take := func(n int) ([]byte, error) {
		if n > len(said) {
			return nil, io.ErrUnexpectedEOF
		}
		b := said[:n]
		said = said[n:]
		return b, nil
	}
	for i := 0; i < len(text); i++ {
		kind := text[i]
		if kind >= ' ' || kind == '\n' {
			out = append(out, kind)
			continue
		}
		n := 0
		if kind != shortIPv4 {
			if i++; i == len(text) {
				return nil, io.ErrUnexpectedEOF
			}
			n = int(text[i])
		}
		var s string
		switch kind {
		case shortHex, shortBase64, shortBare, shortURL:
			b, err := take(n)
			if err != nil {
				return nil, err
			}
			if kind == shortHex {
				s = hex.EncodeToString(b)
			} else {
				s = base64s[kind].EncodeToString(b)
			}
		case shortIPv4:
			b, err := take(4)
			if err != nil {
				return nil, err
			}
			s = netip.AddrFrom4([4]byte(b)).String()
		case shortAgain:
			if n >= len(before) {
				return nil, errors.New("something is said again that was not said")
			}
			out = append(out, before[n]...)
			if len(out) > MaxLinkProfileSize {
				return nil, errTooLarge
			}
			continue
		default:
			return nil, fmt.Errorf("a character %d", kind)
		}
		if before, out = append(before, s), append(out, s...); len(out) > MaxLinkProfileSize {
			return nil, errTooLarge
		}
	}
	if len(said) > 0 {
		return nil, errors.New("there is more in it than its text has")
	}
	return out, nil
}
