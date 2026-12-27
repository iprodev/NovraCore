// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// The ways through a CDN in which a filter is not to read the name: links have each
// of these forms, and one of them all what the server gives for them, which the API
// sets, and which makes no other way of any.
func TestWhatLinksGiveOfTheFormsOfACDN(t *testing.T) {
	ts, ws, x := cdnServer(t, "hello.novra.test", nil)
	given := func() (all []hellos.Given, digests []string) {
		t.Helper()
		names, by := waysOf(t, ts)
		if got := strings.Join(names, ", "); got != "cdn:whole, cdn:decoy, cdn:oob, cdn:split, cdn:disorder, cdn:records, cdn:pieces, cdn:sni, "+
			"xhttp:whole, xhttp:decoy, xhttp:oob, xhttp:split, xhttp:disorder, xhttp:records, xhttp:pieces, xhttp:sni, xhttp:h3-stun, xhttp:h3, xhttp:h3-own" {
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
	if len(before) != 10 || slices.ContainsFunc(before, func(g hellos.Given) bool { return !g.Empty() }) {
		t.Fatalf("given before anything is set: %+v", before)
	}

	set := hellos.Given{
		Settings: hellos.Settings{Names: []string{"a.example.test", "b.example.test"}, Clean: []string{"203.0.113.5"}, TTL: 6, Split: 3, Record: 8},
		By: map[string]hellos.Settings{
			"432-11": {Names: []string{"c.example.test"}, Forms: []string{"decoy", "whole"}},
			"IR":     {TTL: 9},
		},
	}
	var now hellos.Given
	if _, err := ts.call("PUT", "/api/cdn", set, &now); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.call("GET", "/api/cdn", nil, &now); err != nil || !slices.Equal(now.Names, set.Names) || now.By["IR"].TTL != 9 || now.Split != 3 || now.Record != 8 {
		t.Errorf("as it is kept: %+v, %v", now, err)
	}
	after, same := given()
	if raw, _ := json.Marshal(after[0]); len(after) != 10 || slices.ContainsFunc(after[1:], func(g hellos.Given) bool { return !g.Empty() }) || !strings.Contains(string(raw), "c.example.test") || !slices.Equal(after[0].By["432-11"].Forms, []string{"decoy", "whole"}) {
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
	// v0.83 looks for it, and in XHTTP's where there is no other; in a form that
	// core v0.85 knows, but where there is no such.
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
	ofForms := func(in Inbound, forms ...string) Inbound { in.Forms = forms; return in }
	for want, ways := range map[string][]Inbound{
		"xhttp:oob":    {ofForms(f.Inbounds[2], "split"), ofForms(f.Inbounds[3], "split", "oob")},
		"cdn:disorder": {ofForms(f.Inbounds[3], "records"), ofForms(f.Inbounds[2], "whole", "disorder", "split")},
		"tls:split":    {ofForms(f.Inbounds[0], "whole", "split")},
		// Straight to the server alone no core before v0.86 looks for it.
		"tls:decoy":     {f.Inbounds[0]},
		"xhttp:records": {f.Inbounds[0], ofForms(f.Inbounds[3], "whole", "records")},
	} {
		if got := in(ways...); !slices.Equal(got, []string{want}) {
			t.Errorf("given in %v, and not in %s", got, want)
		}
	}

	for what, bad := range map[string]string{
		"a name":     `{"names":["not a name"]}`,
		"an address": `{"clean":["a.example.test"]}`,
		"a form":     `{"forms":["whole","half"]}`,
		"a network":  `{"by":{"MCI":{"ttl":3}}}`,
		"a place":    `{"split":5}`,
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

	// Which ways can have which.
	through := []Inbound{{Type: InboundCDN, Host: "a.test", Path: "/x"}, {Type: InboundXHTTP, Host: "a.test", Path: "/x"}}
	straight := []Inbound{{Type: InboundTLS, Name: "a.test"}, {Type: InboundXHTTP, Name: "a.test", Path: "/x"}, {Type: InboundReality, Address: "a.test", Target: "b.test:443"}}
	neither := []Inbound{{Type: InboundXHTTP, Address: "a.test", Path: "/x", Plain: true}, {Type: InboundQUIC, Name: "a.test"}}
	own, reality := straight[:2], straight[2:]
	for forms, where := range map[string][][]Inbound{
		"decoy": {through, own}, "oob": {through, own}, "decoy oob whole": {through, own}, "decoy decoy": nil, "split split": nil, "fake": nil, "ech": {through},
		"split": {through, straight}, "disorder": {through, straight}, "records": {through, straight}, "whole records split disorder": {through, straight},
	} {
		for _, in := range slices.Concat(through, straight, neither) {
			in.Forms = strings.Fields(forms)
			may := slices.ContainsFunc(where, func(ins []Inbound) bool {
				return slices.ContainsFunc(ins, func(o Inbound) bool { return o.Type == in.Type && o.Host == in.Host && o.Plain == in.Plain })
			})
			if err := in.validate(); (err == nil) != may {
				t.Errorf("forms %q of %s, through a CDN %v: %v", forms, in.Type, in.viaCDN(), err)
			}
		}
	}
	// Where none are named, one straight to the server under its own name has what
	// one through a CDN has, but for the name encrypted; one over REALITY has none
	// that hides it; and with no name to hide or cut, none is about it.
	for _, in := range own {
		if got := strings.Join(in.forms(false), " "); got != "whole decoy oob split disorder records pieces sni" {
			t.Errorf("the forms of %s where none are named: %s", in.Type, got)
		}
	}
	if got := strings.Join(reality[0].forms(false), " "); got != "whole pieces sni" {
		t.Errorf("the forms of REALITY where none are named: %s", got)
	}
	for _, named := range [][]string{nil, hellos.Straight} {
		for _, in := range []Inbound{{Type: InboundTLS, Address: "203.0.113.1", Forms: named}, {Type: InboundXHTTP, Address: "203.0.113.1", Path: "/x", Forms: named}} {
			if got := strings.Join(in.forms(true), " "); got != "whole split records pieces" {
				t.Errorf("the forms of %s that sends no name, where %v are named: %s", in.Type, named, got)
			}
		}
	}

	// Each carries: a decoy cannot go here, the CDN being on this machine, and so
	// the hello goes as it is; the CDN leaves an urgent byte out, and puts what
	// comes in two pieces together.
	_, by := waysOf(t, ts)
	dest, body := payloadServer(t, 1<<16)
	for way, at := range map[string]*edge{"cdn:": ws, "xhttp:": x} {
		for _, form := range []string{config.FormDecoy, config.FormOOB, config.FormSplit, config.FormDisorder, config.FormRecords} {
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

// The ways straight to a server carry in each of the forms; over REALITY, which has
// those in two pieces where they were chosen, no other is made. Those of the server's
// own name that hide it say that they wait, for the clients that would not have them
// do so.
func TestTheWaysStraightToAServerInEachForm(t *testing.T) {
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("the real site")) }))
	_, cert := testCA(t, "www.target.test")
	site.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	site.StartTLS()
	defer site.Close()
	two := []string{config.FormSplit, config.FormDisorder, config.FormRecords}
	at := func() string { return fmt.Sprintf("127.0.0.1:%d", freePort(t, false)) }
	realityAt, xhttpAt := at(), at()
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundReality, Listen: realityAt, Address: realityAt, Target: strings.TrimPrefix(site.URL, "https://"), ServerNames: []string{"www.target.test"}, Forms: two},
			Inbound{Type: InboundXHTTP, Listen: xhttpAt, Address: xhttpAt, Name: "x.novra.test", Path: "/a-secret-path"})
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	dest, body := payloadServer(t, 1<<18)
	seen := map[string][]string{}
	for _, c := range p.Chains {
		if c.OverDNS() {
			continue
		}
		kind, form := c.Session.Type, c.Session.Form()
		seen[kind] = append(seen[kind], form)
		// What the server is sent first goes through here.
		var first firstBytes
		ch, err := build(t, withOptions(t, c, func(o map[string]any) {
			o["server"] = first.before(t, o["server"].(string))
			if waits := o["waits"] == true; waits != (kind != "reality" && hellos.Hides(form)) {
				t.Errorf("%s:%s waits: %v", kind, form, waits)
			}
		}), 20*time.Second)
		if err != nil {
			t.Errorf("%s:%s: %v", kind, form, err)
			continue
		}
		if got, err := fetch(t, ch, dest.URL); err != nil || !bytes.Equal(got, body) {
			t.Errorf("%s:%s: fetched %d bytes, %v", kind, form, len(got), err)
		}
		ch.Close()
		b := first.of(1024)
		if inRecords := b[0] == 0x16 && int(b[3])<<8|int(b[4]) == hellos.Initial().Record && b[10] == 0x16; inRecords != (form == config.FormRecords) {
			t.Errorf("%s:%s: begins with %x", kind, form, b[:11])
		}
		for _, as := range []string{config.FormDecoy, config.FormOOB, config.FormWhole} {
			if kind != "reality" && as != config.FormWhole {
				continue
			}
			ch, err := build(t, withOptions(t, c, func(o map[string]any) { delete(o, "fragment"); o["hello"] = map[string]any{"as": as} }), 5*time.Second)
			if !errors.Is(err, transport.ErrBadOptions) {
				t.Errorf("%s straight to the server as %s: %v", kind, as, err)
				if ch != nil {
					ch.Close()
				}
			}
		}
	}
	for kind, want := range map[string][]string{"tls": hellos.Straight, "xhttp": hellos.Straight, "reality": two} {
		if !slices.Equal(seen[kind], want) {
			t.Errorf("the ways over %s are in the forms %v", kind, seen[kind])
		}
	}
}

// firstBytes keeps what connections through it begin with.
type firstBytes struct {
	mu   sync.Mutex
	seen []byte // of the first one
	kept bool
}

// before is an address in front of to.
func (f *firstBytes) before(t *testing.T, to string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				far, err := net.Dial("tcp", to)
				if err != nil {
					return
				}
				defer far.Close()
				f.mu.Lock()
				mine := !f.kept
				f.kept = true
				f.mu.Unlock()
				go func() { io.Copy(c, far); c.Close() }()
				b := make([]byte, 32<<10)
				for {
					n, err := c.Read(b)
					if err != nil {
						return
					}
					if f.mu.Lock(); mine && len(f.seen) < 4096 {
						f.seen = append(f.seen, b[:n]...)
					}
					f.mu.Unlock()
					if _, err := far.Write(b[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// of is the first n bytes, or as many zeros where fewer came.
func (f *firstBytes) of(n int) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := make([]byte, n)
	copy(b, f.seen)
	return b
}
