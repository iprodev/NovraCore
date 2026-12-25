// SPDX-License-Identifier: AGPL-3.0-or-later

package hellos

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Each setting is the user's where they set one, else the server's for the
// nearest network it names one for, else its for all, else what comes with
// Novra; and it is known which.
func TestOn(t *testing.T) {
	var given Given
	if err := json.Unmarshal([]byte(`{"names":["all.example.test"],"clean":["203.0.113.1"],"by":{
		"432-11":{"names":["mci.example.test"],"clean":["203.0.113.11"]},
		"IR":{"names":["ir.example.test"],"clean":["203.0.113.98"],"ttl":9,"record":2},
		"DE":{"ttl":4}},"split":1,"record":8}`), &given); err != nil {
		t.Fatal(err)
	}
	if err := given.Validate(); err != nil {
		t.Fatal(err)
	}
	mci := []string{"432-11", "AS64500", "IR"}
	first := Initial()
	// numbers are s with what it leaves out of the two as it comes with Novra.
	numbers := func(s Settings) Settings {
		if s.Split == 0 {
			s.Split = first.Split
		}
		if s.Record == 0 {
			s.Record = first.Record
		}
		return s
	}
	for _, tc := range []struct {
		name  string
		user  Settings
		given Given
		keys  []string
		want  Now
	}{
		{"nothing set", Settings{}, Given{}, nil, Now{numbers(Settings{Names: first.Names, Forms: first.Forms}), Builtin, Builtin, Builtin, Builtin, Builtin}},
		{"for all", Settings{}, given, nil,
			Now{Settings{Names: []string{"all.example.test"}, Clean: []string{"203.0.113.1"}, Split: 1, Record: 8, Forms: first.Forms}, Panel, Builtin, Panel, Panel, Builtin}},
		{"for the mobile network, and what it leaves out for the country", Settings{}, given, mci,
			Now{Settings{Names: []string{"mci.example.test"}, Clean: []string{"203.0.113.11", "203.0.113.98", "203.0.113.1"}, TTL: 9, Split: 1, Record: 2, Forms: first.Forms}, Panel, Panel, Panel, Panel, Builtin}},
		{"the user's before all", Settings{Names: []string{"mine.example.test"}, Split: 3, Forms: []string{Urgent}}, given, mci,
			Now{Settings{Names: []string{"mine.example.test"}, Clean: []string{"203.0.113.11", "203.0.113.98", "203.0.113.1"}, TTL: 9, Split: 3, Record: 2, Forms: []string{Urgent}}, User, Panel, User, Panel, User}},
	} {
		if got := On(tc.user, tc.given, tc.keys); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n%+v, want\n%+v", tc.name, got, tc.want)
		}
	}
	if len(first.Names) == 0 || !slices.Equal(first.Forms, Forms) || first.TTL != 0 || first.Split != 2 || first.Record != 5 {
		t.Errorf("comes with Novra: %+v", first)
	}
	if !(Given{}).Empty() || given.Empty() || !reflect.DeepEqual(given.By["DE"], Settings{TTL: 4}) ||
		(Given{Settings: Settings{Split: 1}}).Empty() || (Given{Settings: Settings{Record: 1}}).Empty() {
		t.Error("what sets nothing")
	}
}

func TestValidate(t *testing.T) {
	many := func(n int, s string) []string { return slices.Repeat([]string{s}, n) }
	for raw, want := range map[string]string{
		`{}`: "", `{"forms":["oob"],"names":["a-b.example.test"],"clean":["203.0.113.7","203.0.113.7:8443","[2001:db8::1]:443","2001:db8::1"],"ttl":64}`: "",
		`{"names":["example"]}`:          "names",
		`{"names":["exa mple.test"]}`:    "names",
		`{"names":["a.test","a.test"]}`:  "twice",
		`{"ttl":65}`:                     "ttl",
		`{"ttl":-1}`:                     "ttl",
		`{"split":4,"record":64}`:        "",
		`{"split":5}`:                    "split",
		`{"split":-1}`:                   "split",
		`{"record":65}`:                  "record",
		`{"record":-1}`:                  "record",
		`{"clean":["cdn.example.test"]}`: "clean",
		`{"clean":["203.0.113.7:0"]}`:    "port",
		`{"forms":["fake"]}`:             "forms",
		`{"forms":["oob","oob"]}`:        "twice",
		`{"by":{"Iran":{}}}`:             "by",
		`{"by":{"432-1":{}}}`:            "by",
		`{"by":{"IR":{"ttl":99}}}`:       "IR: ttl",
	} {
		var g Given
		if err := json.Unmarshal([]byte(raw), &g); err != nil {
			t.Fatal(err)
		}
		if err := g.Validate(); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", raw, err)
		}
	}
	if (Settings{Names: many(MostNames+1, "a.test")}).Validate() == nil || (Settings{Clean: many(MostClean+1, "203.0.113.7")}).Validate() == nil {
		t.Error("more than there may be")
	}
}

// A way given by a server newer than the client is one it can take: what it
// does not know of it is left out.
func TestWhatANewerServerGives(t *testing.T) {
	var o struct {
		Hello *Option `json:"hello"`
	}
	dec := json.NewDecoder(strings.NewReader(`{"hello":{"as":"decoy","names":["a.example.test","*"],"clean":["203.0.113.7","somewhere"],"ttl":900,"split":9,"record":-3,"forms":["fake","oob"],"more":true,
		"by":{"IR":{"names":["b.example.test"],"forms":["fake"],"more":[1]},"planet":{"ttl":3}}}}`))
	dec.DisallowUnknownFields() // as a way's options are read
	if err := dec.Decode(&o); err != nil {
		t.Fatal(err)
	}
	want := Option{As: Decoy, Given: Given{Settings: Settings{Names: []string{"a.example.test"}, Clean: []string{"203.0.113.7"}, Forms: []string{"oob"}},
		By: map[string]Settings{"IR": {Names: []string{"b.example.test"}, Forms: []string{}}}}}
	if !reflect.DeepEqual(*o.Hello, want) || o.Hello.Validate() != nil {
		t.Errorf("read as %+v, want %+v", *o.Hello, want)
	}
	if now := On(Settings{}, o.Hello.Given, []string{"IR"}); !slices.Equal(now.Forms, []string{"oob"}) || !slices.Equal(now.Names, []string{"b.example.test"}) {
		t.Errorf("what holds: %+v", now)
	}
	for _, as := range append([]string{"", "fake"}, Forms...) {
		if err := (Option{As: as}).Validate(); (err == nil) != slices.Contains([]string{Decoy, Urgent, Split, Disorder, Records}, as) {
			t.Errorf("a way as %q: %v", as, err)
		}
	}
}
