// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// shortSampleSum is the sample's as it was released. It does not change: with another sample
// no short link made before is read (shortSample).
const shortSampleSum = "8db923060f320ea54b2632eb5dc43934cfc37908ce6366aaec049427d538e036"

func TestTheSampleStays(t *testing.T) {
	if sum := sha256.Sum256([]byte(shortSample)); hex.EncodeToString(sum[:]) != shortSampleSum {
		t.Errorf("the sample is %d bytes, %x: short links made with another are not read any more", len(shortSample), sum)
	}
}

// Links that were given out open to what they opened to, in every version from now on. The
// files have them without novra:// before them, as no whole link may be in the repository.
func TestShortLinksGivenOut(t *testing.T) {
	files, _ := filepath.Glob("testdata/short/*.txt")
	if len(files) < 4 {
		t.Fatalf("only %d links", len(files))
	}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		link, want, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
		p, err := DecodeLink(LinkScheme + link)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got, _ := json.Marshal(p); string(got) != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, want)
		}
	}
}

// shortServer is a profile with the ways of so many servers, their keys and addresses made up.
func shortServer(r *rand.Rand, servers int) Profile {
	random := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return b
	}
	hexes := func(n int) string { return hex.EncodeToString(random(n)) }
	text := func(n int) string { return base64.StdEncoding.EncodeToString(random(n)) }
	p := Profile{Schema: SchemaVersion, ID: "novra-" + hexes(6) + "-" + hexes(6), Name: "Server"}
	user := hexes(32)
	for n := range servers {
		at, key := fmt.Sprintf("203.0.113.%d", n+1), hexes(32)
		add := func(exit, wire, carrier map[string]any, o map[string]any, forms ...map[string]any) {
			for _, f := range append([]map[string]any{{}}, forms...) {
				so := map[string]any{"server_key": key, "user_key": user}
				for k, v := range o {
					so[k] = v
				}
				for k, v := range f {
					if so[k] = v; v == nil {
						delete(so, k)
					}
				}
				c := Chain{Exit: stageOf(exit), Carrier: stageOf(carrier)}
				s := stageOf(so)
				if c.Session = &s; wire != nil {
					w := stageOf(wire)
					c.Wire = &w
				}
				p.Chains = append(p.Chains, c)
			}
		}
		relay, direct := map[string]any{"type": "relay"}, map[string]any{"type": "direct"}
		as := func(form string) map[string]any {
			return map[string]any{"fragment": nil, "hello": map[string]any{"as": form}}
		}
		tiny := map[string]any{"fragment": map[string]any{"size": []int{1, 4}, "delay_ms": []int{5, 15}, "name_only": true}}
		sealed := text(71)
		add(relay, nil, direct, map[string]any{"type": "cdn", "server": "cdn.example.test:443", "host": "cdn.example.test", "path": "/" + hexes(8), "servers": []string{at, "203.0.113.200"}, "fragment": false},
			as("decoy"), as("oob"), as("split"), as("disorder"), as("records"), map[string]any{"ech": map[string]string{"cdn.example.test": sealed}}, map[string]any{"fragment": true}, tiny)
		add(relay, nil, direct, map[string]any{"type": "webrtc", "server": at + ":7882", "ufrag": "Ab+/", "pwd": text(18), "dtls": hexes(32)},
			map[string]any{"relays": []map[string]any{{"urls": []string{"turn:" + at + ":3478?transport=udp"}, "username": "1800000000:ali", "credential": text(20)}}})
		add(relay, nil, direct, map[string]any{"type": "quic", "server": at + ":443", "name": "www.example.test", "obfs": hexes(16), "pins": []string{hexes(32)}, "ports": "20000-20100"},
			map[string]any{"first": "stun"}, map[string]any{"first": "dns"})
		add(relay, nil, direct, map[string]any{"type": "xhttp", "server": "h2.example.test:443", "host": "h2.example.test", "path": "/" + hexes(8), "fragment": false},
			as("decoy"), as("records"), map[string]any{"fragment": nil, "http3": true, "first": "stun"}, map[string]any{"fragment": nil, "http3": true, "first": "dns"}, map[string]any{"fragment": nil, "http3": true})
		add(relay, nil, direct, map[string]any{"type": "tls", "server": "[2001:db8::7]:443", "name": "www.example.test", "pins": []string{hexes(32)}, "fragment": false}, as("decoy"))
		add(relay, nil, direct, map[string]any{"type": "ssh", "server": at + ":2222", "user": "ubuntu", "password": hexes(16), "host_key": hexes(32)})
		add(relay, nil, direct, map[string]any{"type": "scrambled", "server": at + ":49400", "secret": hexes(16)}, map[string]any{"first": "uneven"})
		add(map[string]any{"type": "socks5"}, map[string]any{"type": "dns", "zone": "t.example.test", "stealth": true}, map[string]any{"type": "dns", "resolvers": []string{"8.8.8.8:53", "1.1.1.1:53"}, "records": map[string]string{at: "txt"}}, map[string]any{"type": "noise-kcp"})
	}
	return p
}

// stageOf is a stage of these options.
func stageOf(o map[string]any) Stage {
	raw, err := json.Marshal(o)
	if err != nil {
		panic(err)
	}
	return Stage{Type: o["type"].(string), Options: raw}
}

// shortWARP is a profile with the ways of a WARP device, over those of below if there are any.
func shortWARP(r *rand.Rand, below ...Chain) Profile {
	p := Profile{Schema: SchemaVersion, ID: "warp", Name: "WARP"}
	random := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	device := map[string]string{"id": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "token": "00112233-4455-6677-8899-aabbccddeeff"}
	second := random(138)
	for _, o := range []map[string]any{
		{"type": "warp-wg", "private_key": random(32), "peer_public_key": random(32), "reserved": []int{12, 200, 31}, "endpoint": "192.0.2.1:2408", "addresses": []string{"172.16.0.2", "2001:db8:110:8a36:df92:102a:9602:fa18"}, "device": device},
		{"type": "warp-masque", "private_key": second, "endpoint": "192.0.2.2:443", "addresses": []string{"172.16.0.2"}, "device": device},
		{"type": "warp-masque-h2", "private_key": second, "endpoint": "192.0.2.2:443", "addresses": []string{"172.16.0.2"}, "device": device},
	} {
		if len(below) == 0 {
			p.Chains = append(p.Chains, Chain{Exit: stageOf(o), Carrier: stageOf(map[string]any{"type": "direct"})})
		}
		for _, c := range below {
			c.Via = append([]Stage{c.Exit}, c.Via...)
			c.Exit = stageOf(o)
			p.Chains = append(p.Chains, c)
		}
	}
	return p
}

// A short link opens to what the link opens to, to the letter: a server's with all its ways,
// some off or in the user's own order, several servers' in one profile, WARP's, over a server
// too, one that was put together by hand, and ways and options that no version knows.
func TestShortLinkHoldsTheSame(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	one := shortServer(r, 1)
	off := shortServer(r, 1)
	for i := range off.Chains {
		off.Chains[i].Off = i%3 == 0
	}
	own := shortServer(r, 1)
	r.Shuffle(len(own.Chains), func(i, j int) { own.Chains[i], own.Chains[j] = own.Chains[j], own.Chains[i] })
	old := shortServer(r, 1)
	old.Chains[1].Old = true
	strange := Profile{Schema: SchemaVersion, ID: "a", Name: "\"+{}\"\n\t\x01<&>\u2028🇵🇱 "}
	for _, raw := range []string{
		`{"type":"later","null":null,"a":{"b":[1,2.5e3,null,"x\ny"],"é":"\u0001"},"+":"+{","n":123456789012345678}`,
		`{"type":"later","null":1,"a":{"b":[1,2.5e3,null,"x\ny"],"é":"\u0001"},"+":"+{","n":123456789012345678}`,
		`{"type":"later","null":null,"a":{"b":[1,2.5e3,null,"x\ny"],"é":"\u0001"},"+":"+{","n":123456789012345678}`,
		`{"type":"later","hex":"DEADBEEFDEADBEEF","odd":"abcdefabcdefabc","long":"` + strings.Repeat("0a", 700) + `","b64":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("Novra7"), 200)) + `","url":"` + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb, 0xef, 0x3e}, 9)) + `","at":["010.0.0.1","1.2.3","1.2.3.4.5","255.255.255.255","256.1.1.1"]}`,
	} {
		var s Stage
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatal(err)
		}
		strange.Chains = append(strange.Chains, Chain{Exit: Stage{Type: "relay"}, Session: &s, Carrier: Stage{Type: "direct"}})
	}
	bare := Profile{Schema: SchemaVersion, ID: "bare", Name: "bare", Chains: []Chain{{Exit: Stage{Type: "relay"}, Carrier: Stage{Type: "direct"}}}}
	for name, p := range map[string]Profile{
		"a server": one, "ways off": off, "in the user's order": own, "a way no longer given": old, "three servers": shortServer(r, 3),
		"WARP": shortWARP(r), "WARP over a server": shortWARP(r, one.Chains...), "strange": strange, "bare": bare, "by hand": parseExample(t),
	} {
		link, err := EncodeLink(p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want, err := DecodeLink(link)
		if err != nil {
			t.Fatal(err)
		}
		packed, err := packShort(want)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, err := DecodeLink(linkOf(packed)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v\n%+v\nwant\n%+v", name, err, got, want)
		}
		short, err := EncodeShortLink(p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// One of these has a long secret that repeats itself, which DEFLATE makes less of than
		// bytes are: that link stays as it was.
		if as := map[bool]string{false: linkOf(packed), true: link}[name == "strange"]; short != as {
			t.Errorf("%s: %d characters, short %d", name, len(link), len(short))
		}
		t.Logf("%-22s %2d ways: %4d characters, short %4d", name, len(p.Chains), len(link), len(short))
	}
	if _, err := EncodeShortLink(Profile{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("no profile: %v", err)
	}
}

// Each key and each way is there once.
func TestAShortLinkSaysAWayOnce(t *testing.T) {
	p := shortServer(rand.New(rand.NewPCG(3, 4)), 1)
	lines, err := shortText(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1+len(p.Chains) {
		t.Fatalf("%d lines of %d ways", len(lines), len(p.Chains))
	}
	ways := 0
	for _, l := range lines[1:] {
		if strings.HasPrefix(l, "{") {
			ways++
		}
		if strings.Contains(l, `"direct"`) || strings.Contains(l, `"relay"`) {
			t.Errorf("what is always so is said: %s", l)
		}
	}
	if ways != 8 {
		t.Errorf("%d ways are said whole, not 8:\n%s", ways, strings.Join(lines, "\n"))
	}
	b := shortBytes{said: map[string]int{}}
	b.add(strings.Join(lines, "\n"))
	for _, key := range strings.Split(p.Chains[0].Peer(), "/") { // the server's, and the user's
		raw, _ := hex.DecodeString(key)
		if n := bytes.Count(b.bytes, raw); n != 1 {
			t.Errorf("a key is there %d times", n)
		}
	}
}

// packedOf is a short link's of a text and bytes, whole.
func packedOf(text, said []byte) []byte {
	b := bytes.NewBuffer([]byte{shortLink})
	w, _ := flate.NewWriterDict(b, flate.BestCompression, []byte(shortSample))
	w.Write(text)
	w.Close()
	b.Write(said)
	return binary.BigEndian.AppendUint32(b.Bytes(), crc32.ChecksumIEEE(b.Bytes()))
}

func linkOf(packed []byte) string {
	return LinkScheme + base64.RawURLEncoding.EncodeToString(packed)
}

// A short link that is not whole, was changed on its way or was made up gives an error, and no
// more than any link may.
func TestShortLinkRejects(t *testing.T) {
	short, err := EncodeShortLink(shortServer(rand.New(rand.NewPCG(5, 6)), 1))
	if err != nil {
		t.Fatal(err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i := len(LinkScheme); i < len(short); i++ {
		if _, err := DecodeLink(short[:i]); !errors.Is(err, ErrBadLink) {
			t.Fatalf("its first %d characters: %v", i, err)
		}
		other := alphabet[(strings.IndexByte(alphabet, short[i])+1+i%62)%64]
		if _, err := DecodeLink(short[:i] + string(other) + short[i+1:]); !errors.Is(err, ErrBadLink) {
			t.Fatalf("character %d changed: %v", i, err)
		}
	}
	if _, err := DecodeLink(short + "AAAA"); !errors.Is(err, ErrBadLink) {
		t.Errorf("more after it: %v", err)
	}
	first := "[\"a\",\"a\"]\n"
	way := `{"type":"tls","server":"a.test:443"}`
	if _, err := DecodeLink(linkOf(packedOf([]byte(first+way), nil))); err != nil {
		t.Fatal(err)
	}
	next := packedOf([]byte(first+way), nil)
	next = append([]byte{14}, next[1:len(next)-4]...)
	next = binary.BigEndian.AppendUint32(next, crc32.ChecksumIEEE(next))
	for name, packed := range map[string][]byte{
		"a number of later":              next,
		"nothing":                        packedOf(nil, nil),
		"no ways":                        packedOf([]byte(first), nil),
		"no name":                        packedOf([]byte("[\"a\"]\n"+way), nil),
		"not JSON":                       packedOf([]byte(first+"way"), nil),
		"half an object":                 packedOf([]byte(first+"{\"a\":"), nil),
		"null":                           packedOf([]byte(first+"null"), nil),
		"as null, with something":        packedOf([]byte(first+"null\n+{\"a\":1}"), nil),
		"null more than the one before":  packedOf([]byte(first+way+"\n+null"), nil),
		"a list":                         packedOf([]byte(first+"[]"), nil),
		"as one before the first":        packedOf([]byte(first+"+{}"), nil),
		"as one that is not there":       packedOf([]byte(first+way+"\n2+{}"), nil),
		"as itself":                      packedOf([]byte(first+way+"\n0+{}"), nil),
		"as one very far back":           packedOf([]byte(first+way+"\n99999999999999999999+{}"), nil),
		"a number below nothing":         packedOf([]byte(first+way+"\n-1+{}"), nil),
		"more bytes than are said":       packedOf([]byte(first+way), []byte("x")),
		"fewer":                          packedOf([]byte(first+`{"type":"tls","a":"`+"\x01\x20"+`"}`), []byte("x")),
		"an address of three bytes":      packedOf([]byte(first+`{"type":"tls","a":"`+"\x05"+`"}`), []byte("xyz")),
		"how many is missing":            packedOf([]byte(first+way+"\x01"), nil),
		"again what was not said":        packedOf([]byte(first+`{"type":"tls","a":"`+"\x06\x00"+`"}`), nil),
		"a character there is none of":   packedOf([]byte(first+`{"type":"tls","a":"`+"\x07\x00"+`"}`), nil),
		"what there is none of a chain":  packedOf([]byte(first+`{"type":"tls","/old":true}`), nil),
		"no kind":                        packedOf([]byte(first+`{"server":"a.test:443"}`), nil),
		"not deflated":                   append([]byte{shortLink}, "plain text plain text"...),
		"a text too large":               packedOf(append([]byte(first+way), bytes.Repeat([]byte(" "), MaxLinkProfileSize)...), nil),
		"bytes too many":                 packedOf([]byte(first+`{"type":"tls","a":"`+strings.Repeat("\x01\xff", 200)+`"}`), make([]byte, 200*255)),
		"the same again too often":       packedOf([]byte(first+`{"type":"tls","a":"`+"\x01\xff"+strings.Repeat("\x06\x00", 200)+`"}`), make([]byte, 255)),
		"ways too many":                  packedOf([]byte(first+`{"type":"tls","a":"`+strings.Repeat("a", 2000)+`"}`+strings.Repeat("\n+{}", 40)), nil),
		"small ways, but very many more": packedOf([]byte(first+way+strings.Repeat("\n+{}", 12000)), nil),
	} {
		p, err := DecodeLink(linkOf(packed))
		if !errors.Is(err, ErrBadLink) {
			t.Errorf("%s: %v, %d ways", name, err, len(p.Chains))
		}
	}
	if _, err := DecodeLink(linkOf(next)); !strings.Contains(fmt.Sprint(err), "newer") {
		t.Errorf("a packing of later: %v", err)
	}
}

// As large as a link may be, it is packed closer too; larger, there is no link.
func TestShortLinkOfALargeProfile(t *testing.T) {
	large := func(n int) Profile {
		p := Profile{Schema: SchemaVersion, ID: "a", Name: "a"}
		s := stageOf(map[string]any{"type": "tls", "a": ""})
		p.Chains = []Chain{{Exit: Stage{Type: "relay"}, Session: &s, Carrier: Stage{Type: "direct"}}}
		raw, _ := json.Marshal(p)
		s = stageOf(map[string]any{"type": "tls", "a": strings.Repeat("x", n-len(raw))})
		return p
	}
	most := large(MaxLinkProfileSize)
	short, err := EncodeShortLink(most)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeLink(short); err != nil || len(got.Chains[0].Session.Options) != len(most.Chains[0].Session.Options) {
		t.Errorf("the largest there may be: %v", err)
	}
	if _, err := EncodeShortLink(large(MaxLinkProfileSize + 1)); err == nil {
		t.Error("one larger than a link may hold")
	}
}

// FuzzShortLink opens links of any text and bytes: an error or a profile, no larger than any
// link's; and one that opens can be packed closer again, to the same.
func FuzzShortLink(f *testing.F) {
	for _, p := range []Profile{shortServer(rand.New(rand.NewPCG(7, 8)), 1), shortWARP(rand.New(rand.NewPCG(9, 10)))} {
		lines, err := shortText(p)
		if err != nil {
			f.Fatal(err)
		}
		b := shortBytes{said: map[string]int{}}
		b.add(strings.Join(lines, "\n"))
		f.Add(b.text, b.bytes)
	}
	f.Add([]byte("[\"a\",\"a\"]\n{\"type\":\"tls\"}\n+{\"a\":null}\n2+{\"/off\":true}"), []byte{})
	f.Fuzz(func(t *testing.T, text, said []byte) {
		if len(text) > 2*MaxLinkProfileSize {
			t.Skip()
		}
		packed := packedOf(text, said)
		raw, err := unpackShort(packed)
		if err != nil {
			return
		}
		if len(raw) > MaxLinkProfileSize {
			t.Fatalf("%d bytes", len(raw))
		}
		p, err := DecodeLink(linkOf(packed))
		if err != nil {
			return
		}
		link, err := EncodeLink(p)
		if err != nil {
			t.Fatal(err)
		}
		want, err := DecodeLink(link)
		if err != nil {
			return // what it is with its text escaped is too large
		}
		short, err := EncodeShortLink(p)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := DecodeLink(short); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%v\n%+v\nwant\n%+v", err, got, want)
		}
	})
}
