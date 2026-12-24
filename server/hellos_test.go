// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/hellos"
	"github.com/iprodev/novracore/internal/transport"
)

// A way through a CDN whose first message shows another name, or none: links
// have both forms, and one of them what the server gives for them all, which
// the API sets, and which makes no other way of any.
func TestWhatLinksGiveOfTheFormsOfACDN(t *testing.T) {
	ts, ws, _ := cdnServer(t, "hello.novra.test", nil)
	given := func() (all []hellos.Given, digests []string) {
		t.Helper()
		names, by := waysOf(t, ts)
		if got := strings.Join(names[:5], ", "); got != "cdn:whole, cdn:decoy, cdn:oob, cdn:pieces, cdn:sni" {
			t.Fatalf("the ways: %s", got)
		}
		for _, n := range names {
			digests = append(digests, by[n].Digest())
			var o struct {
				Hello *hellos.Option `json:"hello"`
			}
			if err := json.Unmarshal(by[n].Session.Options, &o); err != nil {
				t.Fatal(err)
			}
			if o.Hello == nil {
				continue
			}
			if err := o.Hello.Validate(); err != nil || "cdn:"+o.Hello.As != n {
				t.Errorf("%s: %+v, %v", n, o.Hello, err)
			}
			all = append(all, o.Hello.Given)
		}
		return all, digests
	}
	before, digests := given()
	if len(before) != 2 || !before[0].Empty() || !before[1].Empty() {
		t.Fatalf("given before anything is set: %+v", before)
	}

	set := hellos.Given{
		Settings: hellos.Settings{Names: []string{"a.example.test", "b.example.test"}, Clean: []string{"203.0.113.5"}, TTL: 6},
		By: map[string]hellos.Settings{
			"432-11": {Names: []string{"c.example.test"}, Forms: []string{"decoy", "whole"}},
			"IR":     {TTL: 9},
		},
	}
	var now hellos.Given
	if _, err := ts.call("PUT", "/api/cdn", set, &now); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.call("GET", "/api/cdn", nil, &now); err != nil || !slices.Equal(now.Names, set.Names) || now.By["IR"].TTL != 9 {
		t.Errorf("as it is kept: %+v, %v", now, err)
	}
	after, same := given()
	if raw, _ := json.Marshal(after[0]); len(after) != 2 || !after[1].Empty() || !strings.Contains(string(raw), "c.example.test") || !slices.Equal(after[0].By["432-11"].Forms, []string{"decoy", "whole"}) {
		t.Errorf("given once: %+v", after)
	}
	if !slices.Equal(digests, same) {
		t.Error("what is given makes other ways")
	}
	// It is in the file, and read from it.
	if f := ts.File(); f.CDN.By["IR"].TTL != 9 {
		t.Errorf("the file: %+v", f.CDN)
	}

	for what, bad := range map[string]string{
		"a name":     `{"names":["not a name"]}`,
		"an address": `{"clean":["a.example.test"]}`,
		"a form":     `{"forms":["whole","half"]}`,
		"a network":  `{"by":{"MCI":{"ttl":3}}}`,
		"a word":     `{"warp":["203.0.113.1"]}`,
	} {
		if code, _ := ts.call("PUT", "/api/cdn", json.RawMessage(bad), nil); code != http.StatusBadRequest {
			t.Errorf("%s that is none: %d", what, code)
		}
	}
	var none hellos.Given
	if _, err := ts.call("PUT", "/api/cdn", hellos.Given{}, &none); err != nil || !none.Empty() || !ts.File().CDN.Empty() {
		t.Errorf("taken away: %+v, %v", none, err)
	}

	// The forms are for this kind of way alone.
	for form, ok := range map[string]bool{"decoy": true, "oob": true, "decoy oob whole": true, "decoy decoy": false} {
		in := Inbound{Type: InboundCDN, Host: "a.test", Path: "/x", Forms: strings.Fields(form)}
		if err := in.validate(); (err == nil) != ok {
			t.Errorf("forms %q: %v", form, err)
		}
		in = Inbound{Type: InboundTLS, Name: "a.test", Forms: strings.Fields(form)}
		if err := in.validate(); err == nil {
			t.Errorf("forms %q of a TLS way were taken", form)
		}
	}

	// Each carries: a decoy cannot go here, the CDN being on this machine, and so
	// the hello goes as it is; the CDN leaves an urgent byte out.
	_, by := waysOf(t, ts)
	dest, body := payloadServer(t, 1<<16)
	for _, form := range []string{config.FormDecoy, config.FormOOB} {
		ch, err := build(t, ws.at(t, by["cdn:"+form]), 20*time.Second)
		if err != nil {
			t.Errorf("%s: %v", form, err)
			continue
		}
		for _, st := range ch.Stages() {
			if s, ok := st.(transport.Shows); ok && s.Shown() != "" {
				t.Errorf("%s: a decoy that shows %s went to this machine", form, s.Shown())
			}
		}
		if got, err := fetch(t, ch, dest.URL); err != nil || len(got) != len(body) {
			t.Errorf("%s: fetched %d bytes, %v", form, len(got), err)
		}
		ch.Close()
	}
}
