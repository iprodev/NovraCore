// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// wayTo is a way of kind to addr, of the server with key, as "tls:whole@a"
// says; a "-" before it, turned off.
func wayTo(t *testing.T, key, spec string) Chain {
	t.Helper()
	spec, off := strings.CutPrefix(spec, "-")
	what, addr, _ := strings.Cut(spec, "@")
	kind, form, _ := strings.Cut(what, ":")
	o := map[string]any{"type": kind, "server": addr + ":443", "server_key": key, "user_key": "u"}
	switch form {
	case FormWhole:
		o["fragment"] = false
	case FormPieces:
		o["fragment"] = true
	case FormECH:
		o["ech"] = map[string]string{addr: "one"}
	case FormDecoy, FormOOB:
		o["hello"] = map[string]any{"as": form, "names": []string{"one.example.test"}}
	}
	raw, _ := json.Marshal(o)
	var st Stage
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	return Chain{Exit: Stage{Type: "relay"}, Session: &st, Carrier: Stage{Type: "direct"}, Off: off}
}

// waysTo are ways by their specs, each after its server: "1 tls:whole@a".
func waysTo(t *testing.T, specs ...string) []Chain {
	t.Helper()
	var out []Chain
	for _, s := range specs {
		key, spec, _ := strings.Cut(s, " ")
		out = append(out, wayTo(t, key, spec))
	}
	return out
}

func said(chains []Chain) []string {
	var out []string
	for _, c := range chains {
		off := ""
		if c.Old {
			off = "old "
		}
		if c.Off {
			off += "-"
		}
		what := c.Session.Type
		if f := c.Session.Form(); f != "" {
			what += ":" + f
		}
		key, _, _ := strings.Cut(c.Peer(), "/")
		out = append(out, fmt.Sprintf("%s %s%s@%s", key, off, what, c.Server()))
	}
	return out
}

func TestRenewed(t *testing.T) {
	for _, tt := range []struct {
		name    string
		before  []string
		now     []string
		peer    string
		keep    bool
		ordered bool
		want    []string
	}{
		{name: "the same", before: []string{"1 tls:whole@a", "1 -quic@a"}, now: []string{"1 tls:whole@a", "1 quic@a"}, peer: "1/u",
			want: []string{"1 tls:whole@a", "1 -quic@a"}},
		{name: "the giver's order", before: []string{"1 tls:whole@a", "1 -quic@a"}, now: []string{"1 quic@a", "1 ssh@a", "1 tls:whole@a"}, peer: "1/u",
			want: []string{"1 -quic@a", "1 ssh@a", "1 tls:whole@a"}},
		{name: "the user's order, a new way last", before: []string{"1 ssh@a", "1 tls:whole@a", "1 -quic@a"}, now: []string{"1 quic@a", "1 dns@a", "1 tls:whole@a", "1 ssh@a"}, peer: "1/u", ordered: true,
			want: []string{"1 ssh@a", "1 tls:whole@a", "1 -quic@a", "1 dns@a"}},
		{name: "a new form beside its way", before: []string{"1 ssh@a", "1 cdn:whole@c", "1 quic@a"}, now: []string{"1 cdn:ech@c", "1 cdn:whole@c", "1 cdn:pieces@c", "1 quic@a", "1 ssh@a"}, peer: "1/u", ordered: true,
			want: []string{"1 ssh@a", "1 cdn:ech@c", "1 cdn:whole@c", "1 cdn:pieces@c", "1 quic@a"}},
		{name: "another address, off and in its place", before: []string{"1 quic@a", "1 -tls:whole@a", "1 ssh@a"}, now: []string{"1 tls:whole@b", "1 quic@b", "1 ssh@b"}, peer: "1/u", ordered: true,
			want: []string{"1 quic@b", "1 -tls:whole@b", "1 ssh@b"}},
		{name: "the old ways stay, last", before: []string{"1 quic@a", "1 -tls:whole@a"}, now: []string{"1 tls:whole@b", "1 quic@b"}, peer: "1/u", keep: true,
			want: []string{"1 -tls:whole@b", "1 quic@b", "1 old quic@a", "1 old -tls:whole@a"}},
		{name: "and go when asked again", before: []string{"1 -tls:whole@b", "1 quic@b", "1 quic@a", "1 -tls:whole@a"}, now: []string{"1 tls:whole@b", "1 quic@b"}, peer: "1/u",
			want: []string{"1 -tls:whole@b", "1 quic@b"}},
		{name: "a kind turned off altogether", before: []string{"1 quic@a", "1 -xhttp:whole@c"}, now: []string{"1 quic@a", "1 xhttp:ech@c", "1 xhttp:whole@c"}, peer: "1/u",
			want: []string{"1 quic@a", "1 -xhttp:ech@c", "1 -xhttp:whole@c"}},
		{name: "a kind with one form on", before: []string{"1 xhttp:pieces@c", "1 -xhttp:whole@c"}, now: []string{"1 xhttp:ech@c", "1 xhttp:whole@c", "1 xhttp:pieces@c"}, peer: "1/u",
			want: []string{"1 xhttp:ech@c", "1 -xhttp:whole@c", "1 xhttp:pieces@c"}},
		{name: "another server's stay", before: []string{"1 tls:whole@a", "2 tls:whole@b", "1 quic@a", "2 -quic@b"}, now: []string{"1 quic@a", "1 ssh@a", "1 tls:whole@z"}, peer: "1/u",
			want: []string{"1 quic@a", "2 tls:whole@b", "1 ssh@a", "1 tls:whole@z", "2 -quic@b"}},
		{name: "another server's stay in the user's order", before: []string{"1 tls:whole@a", "2 tls:whole@b", "1 quic@a", "2 -quic@b"}, now: []string{"1 quic@a"}, peer: "1/u", ordered: true,
			want: []string{"2 tls:whole@b", "1 quic@a", "2 -quic@b"}},
		{name: "a page's, a server gone and one new", before: []string{"1 tls:whole@a", "2 -tls:whole@b"}, now: []string{"3 tls:whole@c", "2 tls:whole@b"},
			want: []string{"3 tls:whole@c", "2 -tls:whole@b"}},
		{name: "a server the profile has not", before: []string{"1 tls:whole@a"}, now: []string{"2 tls:whole@b"}, peer: "2/u",
			want: []string{"1 tls:whole@a"}},
		{name: "all that is given is off", before: []string{"1 tls:whole@a", "1 -quic@a"}, now: []string{"1 quic@a"}, peer: "1/u",
			want: []string{"1 -quic@a", "1 old tls:whole@a"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := Profile{Schema: SchemaVersion, ID: "a", Name: "a", Chains: waysTo(t, tt.before...)}
			r := Renewal{Peer: tt.peer, Ways: waysTo(t, tt.now...), Ordered: tt.ordered}
			if tt.keep {
				r.Works = p.Chains[0].Digest()
			}
			got, _ := p.Renewed(r)
			if s := said(got.Chains); !slices.Equal(s, tt.want) {
				t.Errorf("ways:\n %q, want\n %q", s, tt.want)
			}
			if err := got.Validate(); err != nil {
				t.Error(err)
			}
			if twice, _ := got.Renewed(r); !slices.Equal(said(twice.Chains), tt.want) {
				t.Errorf("taken up once more:\n %q", said(twice.Chains))
			}
			if s := said(p.Chains); !slices.Equal(s, tt.before) {
				t.Errorf("the profile renewed changed too: %q", s)
			}
		})
	}
}

// Keys given anew are taken up, and are no other way.
func TestRenewedKeys(t *testing.T) {
	old := waysTo(t, "1 cdn:ech@c", "1 quic@a")
	now := waysTo(t, "1 cdn:ech@c", "1 quic@a")
	now[0].Session.Options = bytes.Replace(now[0].Session.Options, []byte(`"one"`), []byte(`"two"`), 1)
	p := Profile{Schema: SchemaVersion, ID: "a", Name: "a", Chains: old}
	got, became := p.Renewed(Renewal{Peer: "1/u", Ways: now})
	if len(became) != 0 {
		t.Errorf("ways became others: %v", became)
	}
	if !bytes.Contains(got.Chains[0].Session.Options, []byte(`"two"`)) {
		t.Errorf("the key: %s", got.Chains[0].Session.Options)
	}
	if !SameWays(old, got.Chains) {
		t.Error("a new key made another way of it")
	}
	if bytes.Equal(WaysTag(old), WaysTag(now)) {
		t.Error("the tag does not tell of a new key")
	}
	now[0], now[1] = now[1], now[0]
	now[0].Off = true
	if !bytes.Equal(WaysTag(got.Chains), WaysTag(now)) {
		t.Error("the tag tells the order, or what is off")
	}

	// So is what a way begins with as its server gives it, but for the form.
	named := func(form, name string) Chain {
		c := wayTo(t, "1", "cdn:"+form+"@c")
		c.Session.Options = bytes.Replace(c.Session.Options, []byte("one.example.test"), []byte(name), 1)
		return c
	}
	if a, b := named(FormDecoy, "a.example.test"), named(FormDecoy, "b.example.test"); a.Digest() != b.Digest() || a.Digest() == named(FormOOB, "a.example.test").Digest() ||
		a.Digest() == wayTo(t, "1", "cdn@c").Digest() || a.Session.Form() != FormDecoy || bytes.Equal(WaysTag([]Chain{a}), WaysTag([]Chain{b})) {
		t.Errorf("other names made another way of it, or are not told of: %s and %s", a.Digest(), b.Digest())
	}
	// Nor does it whether it says, to older clients, that it waits for its turn.
	waits := named(FormDecoy, "a.example.test")
	waits.Session.Options = bytes.Replace(waits.Session.Options, []byte("{"), []byte(`{"waits":true,`), 1)
	if waits.Digest() != named(FormDecoy, "a.example.test").Digest() {
		t.Error("one that says that it waits is another way")
	}

	// And the addresses of a CDN it is tried at first.
	at := func(servers ...string) Chain {
		c := wayTo(t, "1", "cdn:whole@c")
		var o map[string]any
		json.Unmarshal(c.Session.Options, &o)
		o["servers"] = servers
		c.Session.Options, _ = json.Marshal(o)
		return c
	}
	if at("192.0.2.1").Digest() != at("192.0.2.2", "192.0.2.3").Digest() || at("192.0.2.1").Digest() != wayTo(t, "1", "cdn:whole@c").Digest() {
		t.Error("other addresses of a CDN make another way of it")
	}

	relay := func(user string) Chain {
		c := waysTo(t, "1 webrtc@a")[0]
		var o map[string]any
		json.Unmarshal(c.Session.Options, &o)
		o["relays"] = []map[string]any{{"urls": []string{"turn:a:1"}, "username": user, "credential": user}}
		c.Session.Options, _ = json.Marshal(o)
		return c
	}
	if relay("x").Digest() != relay("y").Digest() || relay("x").Digest() == waysTo(t, "1 webrtc@a")[0].Digest() {
		t.Error("a relay's credentials make another way of it")
	}
}

// The resolvers a search put into a way over DNS stay in it, before those
// it is given with, whatever becomes of those.
func TestRenewedKeepsWhatWasFound(t *testing.T) {
	over := func(record string, resolvers ...string) Chain {
		c := wayTo(t, "1", "noise-kcp@a")
		raw, _ := json.Marshal(map[string]any{"type": "dns", "resolvers": resolvers})
		if err := json.Unmarshal(raw, &c.Carrier); err != nil {
			t.Fatal(err)
		}
		c.Wire = &Stage{Type: "dns", Options: json.RawMessage(`{"record":"` + record + `"}`)}
		return c
	}
	p := Profile{Schema: SchemaVersion, ID: "a", Name: "a", Chains: []Chain{over("txt", "192.0.2.7:53", "192.0.2.1:53", "192.0.2.2:53")}}
	digest := p.Chains[0].Digest()
	r := Renewal{Peer: "1/u", Ways: []Chain{over("txt", "192.0.2.1:53", "192.0.2.2:53")}, Works: digest,
		Found: map[string][]string{digest: {"192.0.2.7:53", "192.0.2.8:53"}}}
	got, became := p.Renewed(r)
	if !SameWays(got.Chains, p.Chains) || len(became) != 0 {
		t.Errorf("given as before: %s, %v", got.Chains[0].Carrier.Options, became)
	}
	r.Ways = []Chain{over("txt", "192.0.2.3:53")}
	r.Works = ""
	got, became = p.Renewed(r)
	want := over("txt", "192.0.2.7:53", "192.0.2.3:53")
	if !SameWays(got.Chains, []Chain{want}) || became[digest] != want.Digest() {
		t.Errorf("given another resolver: %s, %v", got.Chains[0].Carrier.Options, became)
	}
}
