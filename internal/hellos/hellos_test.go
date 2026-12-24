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
		"IR":{"names":["ir.example.test"],"clean":["203.0.113.98"],"ttl":9},
		"DE":{"ttl":4}}}`), &given); err != nil {
		t.Fatal(err)
	}
	if err := given.Validate(); err != nil {
		t.Fatal(err)
	}
	mci := []string{"432-11", "AS64500", "IR"}
	first := Initial()
	for _, tc := range []struct {
		name  string
		user  Settings
		given Given
		keys  []string
		want  Now
	}{
		{"nothing set", Settings{}, Given{}, nil, Now{Settings{Names: first.Names, Forms: first.Forms}, Builtin, Builtin, Builtin}},
		{"for all", Settings{}, given, nil, Now{Settings{Names: []string{"all.example.test"}, Clean: []string{"203.0.113.1"}, Forms: first.Forms}, Panel, Builtin, Builtin}},
		{"for the mobile network, and what it leaves out for the country", Settings{}, given, mci,
			Now{Settings{Names: []string{"mci.example.test"}, Clean: []string{"203.0.113.11", "203.0.113.98", "203.0.113.1"}, TTL: 9, Forms: first.Forms}, Panel, Panel, Builtin}},
		{"the user's before all", Settings{Names: []string{"mine.example.test"}, Forms: []string{Urgent}}, given, mci,
			Now{Settings{Names: []string{"mine.example.test"}, Clean: []string{"203.0.113.11", "203.0.113.98", "203.0.113.1"}, TTL: 9, Forms: []string{Urgent}}, User, Panel, User}},
	} {
		if got := On(tc.user, tc.given, tc.keys); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n%+v, want\n%+v", tc.name, got, tc.want)
		}
	}
	if len(first.Names) == 0 || !slices.Equal(first.Forms[:3], []string{Whole, Decoy, Urgent}) || len(first.Forms) != len(Forms) || first.TTL != 0 {
		t.Errorf("comes with Novra: %+v", first)
	}
	if !(Given{}).Empty() || given.Empty() || !reflect.DeepEqual(given.By["DE"], Settings{TTL: 4}) {
		t.Error("what sets nothing")
	}
}

func TestValidate(t *testing.T) {
	many := func(n int, s string) []string { return slices.Repeat([]string{s}, n) }
	for raw, want := range map[string]string{
		`{"as":"decoy"}`: "", `{"as":"oob","forms":["oob"],"names":["a-b.example.test"],"clean":["203.0.113.7","203.0.113.7:8443","[2001:db8::1]:443","2001:db8::1"],"ttl":64}`: "",
		`{"as":"whole"}`:                              "as",
		`{"as":"decoy","names":["example"]}`:          "names",
		`{"as":"decoy","names":["exa mple.test"]}`:    "names",
		`{"as":"decoy","names":["a.test","a.test"]}`:  "twice",
		`{"as":"decoy","ttl":65}`:                     "ttl",
		`{"as":"decoy","ttl":-1}`:                     "ttl",
		`{"as":"decoy","clean":["cdn.example.test"]}`: "clean",
		`{"as":"decoy","clean":["203.0.113.7:0"]}`:    "port",
		`{"as":"decoy","forms":["fake"]}`:             "forms",
		`{"as":"decoy","forms":["oob","oob"]}`:        "twice",
		`{"as":"decoy","by":{"Iran":{}}}`:             "by",
		`{"as":"decoy","by":{"432-1":{}}}`:            "by",
		`{"as":"decoy","by":{"IR":{"ttl":99}}}`:       "IR: ttl",
	} {
		var o Option
		if err := json.Unmarshal([]byte(raw), &o); err != nil {
			t.Fatal(err)
		}
		if err := o.Validate(); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", raw, err)
		}
	}
	if (Settings{Names: many(MostNames+1, "a.test")}).Validate() == nil || (Settings{Clean: many(MostClean+1, "203.0.113.7")}).Validate() == nil {
		t.Error("more than there may be")
	}
}
