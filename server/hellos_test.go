// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// The ways through a CDN whose first message shows another name, or none: links
// have both forms of each, and one of them all what the server gives for them,
// which the API sets, and which makes no other way of any.
func TestWhatLinksGiveOfTheFormsOfACDN(t *testing.T) {
	ts, ws, x := cdnServer(t, "hello.novra.test", nil)
	given := func() (all []hellos.Given, digests []string) {
		t.Helper()
		names, by := waysOf(t, ts)
		if got := strings.Join(names, ", "); got != "cdn:whole, cdn:decoy, cdn:oob, cdn:pieces, cdn:sni, xhttp:whole, xhttp:decoy, xhttp:oob, xhttp:pieces, xhttp:sni, xhttp:h3-stun, xhttp:h3" {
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
			if err := o.Hello.Validate(); err != nil || !strings.HasSuffix(n, ":"+o.Hello.As) {
				t.Errorf("%s: %+v, %v", n, o.Hello, err)
			}
			all = append(all, o.Hello.Given)
		}
		return all, digests
	}
	before, digests := given()
	if len(before) != 4 || slices.ContainsFunc(before, func(g hellos.Given) bool { return !g.Empty() }) {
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
	if raw, _ := json.Marshal(after[0]); len(after) != 4 || slices.ContainsFunc(after[1:], func(g hellos.Given) bool { return !g.Empty() }) || !strings.Contains(string(raw), "c.example.test") || !slices.Equal(after[0].By["432-11"].Forms, []string{"decoy", "whole"}) {
		t.Errorf("given once: %+v", after)
	}
	if !slices.Equal(digests, same) {
		t.Error("what is given makes other ways")
	}
	// It is in the file, and read from it.
	f := ts.File()
	if f.CDN.By["IR"].TTL != 9 {
		t.Errorf("the file: %+v", f.CDN)
	}
	// It is in a way over a WebSocket wherever that stands, which is where core
	// v0.83 looks for it, and in XHTTP's where there is no other.
	in := func(ways ...Inbound) (which []string) {
		t.Helper()
		only := *f
		only.Inbounds = ways
		p, err := UserProfile(&only, ts.public, nil, nil, &f.Users[0])
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range p.Chains {
			var o struct {
				Hello *hellos.Option `json:"hello"`
			}
			if json.Unmarshal(c.Session.Options, &o); o.Hello != nil && !o.Hello.Empty() {
				which = append(which, c.Session.Type+":"+c.Session.Form())
			}
		}
		return which
	}
	if got := in(f.Inbounds[3], f.Inbounds[2]); !slices.Equal(got, []string{"cdn:decoy"}) {
		t.Errorf("given in %v, XHTTP being the first", got)
	}
	if got := in(f.Inbounds[3]); !slices.Equal(got, []string{"xhttp:decoy"}) {
		t.Errorf("given in %v, XHTTP being all there is", got)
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

	// The forms are for the ways through a CDN alone.
	for form, ok := range map[string]bool{"decoy": true, "oob": true, "decoy oob whole": true, "decoy decoy": false} {
		for _, in := range []Inbound{{Type: InboundCDN, Host: "a.test", Path: "/x"}, {Type: InboundXHTTP, Host: "a.test", Path: "/x"}} {
			in.Forms = strings.Fields(form)
			if err := in.validate(); (err == nil) != ok {
				t.Errorf("forms %q of %s: %v", form, in.Type, err)
			}
		}
		for _, in := range []Inbound{{Type: InboundTLS, Name: "a.test"}, {Type: InboundXHTTP, Name: "a.test", Path: "/x"}} {
			in.Forms = strings.Fields(form)
			if err := in.validate(); err == nil {
				t.Errorf("forms %q of %s, straight to the server, were taken", form, in.Type)
			}
		}
	}

	// Each carries: a decoy cannot go here, the CDN being on this machine, and so
	// the hello goes as it is; the CDN leaves an urgent byte out.
	_, by := waysOf(t, ts)
	dest, body := payloadServer(t, 1<<16)
	for way, at := range map[string]*edge{"cdn:": ws, "xhttp:": x} {
		for _, form := range []string{config.FormDecoy, config.FormOOB} {
			at.begin()
			ch, err := build(t, at.at(t, by[way+form]), 20*time.Second)
			if err != nil {
				t.Errorf("%s%s: %v", way, form, err)
				continue
			}
			for _, st := range ch.Stages() {
				if s, ok := st.(transport.Shows); ok && s.Shown() != "" {
					t.Errorf("%s%s: a decoy that shows %s went to this machine", way, form, s.Shown())
				}
			}
			if got, err := fetch(t, ch, dest.URL); err != nil || len(got) != len(body) {
				t.Errorf("%s%s: fetched %d bytes, %v", way, form, len(got), err)
			}
			ch.Close()
			// What the CDN has of the name is the same, seen whole or not.
			if seen, asked, hands := at.what(); hands != 1 || len(asked) == 0 || !bytes.Contains(seen, []byte(at.host)) {
				t.Errorf("%s%s: %d handshakes, asked %q", way, form, hands, asked)
			}
		}
	}
}
