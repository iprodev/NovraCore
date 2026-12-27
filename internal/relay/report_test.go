// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/internal/transport"
)

func TestReport(t *testing.T) {
	sent := Report{Engine: "v0.40.0", OS: "android", Operator: "432-11", Tries: []Try{
		{Way: "reality", Port: 443, Why: "timeout"},
		{Way: "tls", Form: "pieces", Port: 8443, OK: true, MS: 640, Limit: &Limit{Packets: 900, KB: 600, MS: 8000, Renewed: 12, Stopped: 1}},
	}}
	for _, tc := range []struct {
		name string
		keep bool
		full bool
		code transport.DialCode
	}{
		{"kept", true, false, transport.DialOK},
		{"to come later", true, true, transport.DialNotAllowed},
		{"not kept", false, false, transport.DialCommandNotSupported},
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var got []Report
		s := &Server{}
		if tc.keep {
			s.Report = func(_ context.Context, r Report) bool { got = append(got, r); return !tc.full }
		}
		served := make(chan struct{})
		go func() {
			defer close(served)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.Handle(context.Background(), c)
			c.Close()
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		err = SendReport(c, sent)
		c.Close()
		<-served
		ln.Close()
		if transport.CodeOf(err) != tc.code {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.keep && (len(got) != 1 || !reflect.DeepEqual(got[0], sent)) {
			t.Errorf("%s: the server was told %+v", tc.name, got)
		}
	}
}

// A report with more tries than are kept loses the first.
// The names a way showed go with its try: those that are names, a few of them, and
// how they fared in the words there are. Where they make a report too long the
// newest tries are told.
func TestTheNamesOfATry(t *testing.T) {
	tell := func(r Report) (got Report) {
		t.Helper()
		s := &Server{Report: func(_ context.Context, r Report) bool { got = r; return true }}
		a, b := net.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); s.Handle(context.Background(), b); b.Close() }()
		a.SetDeadline(time.Now().Add(5 * time.Second))
		if err := SendReport(a, r); err != nil {
			t.Fatal(err)
		}
		a.Close()
		<-done
		return got
	}
	names := []NameTry{{"a.example.test", NameStopped}, {"b.example.test", NameSilent}, {"c.example.test", NameThrough}, {"d.example.test", ""}}
	got := tell(Report{Tries: []Try{{Way: "cdn", Form: "decoy", OK: true, Fate: FateHealthy, Names: names}}})
	if len(got.Tries) != 1 || !reflect.DeepEqual(got.Tries[0].Names, names) {
		t.Errorf("%+v", got)
	}
	var many []NameTry
	for range MostNames {
		many = append(many, NameTry{"x.example.test", "odd"})
	}
	got = tell(Report{Tries: []Try{{Way: "cdn", Names: append([]NameTry{{"no name", NameThrough}, {"<b>.example.test", ""}, {"a.example.test", NameThrough}}, many...)}}})
	if n := got.Tries[0].Names; len(n) != MostNames || n[0] != (NameTry{"x.example.test", ""}) {
		t.Errorf("of what makes no sense: %+v", n)
	}
	long := strings.Repeat("long-name-", 6)
	r := Report{}
	for i := range maxTries {
		try := Try{Way: "cdn", Port: i + 1}
		for range MostNames {
			try.Names = append(try.Names, NameTry{long + "." + long + ".example.test", NameStopped})
		}
		r.Tries = append(r.Tries, try)
	}
	if got = tell(r); len(got.Tries) == 0 || len(got.Tries) == maxTries || got.Tries[len(got.Tries)-1].Port != maxTries {
		t.Errorf("of a report too long: %d tries", len(got.Tries))
	}
}

// Of a way that begins with what was written for the network, what that is called and how
// it fared are told, and which list of it the client had: of no other way.
func TestWhatIsToldOfPacketsOfItsOwn(t *testing.T) {
	var got Report
	a, b := net.Pipe()
	s := &Server{Report: func(_ context.Context, r Report) bool { got = r; return true }}
	done := make(chan struct{})
	go func() { defer close(done); s.Handle(context.Background(), b); b.Close() }()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	texts := firsts.Digest([]firsts.Beginning{{Name: "a", Packets: []string{"<n>"}}})
	names := []NameTry{{"یاندکس ۲", NameSilent}, {"as-dns", NameAnswered}}
	if err := SendReport(a, Report{Tries: []Try{
		{Way: "xhttp", Form: "h3-own", Port: 443, OK: true, Names: names, Texts: texts},
		{Way: "quic", Form: "own", Why: "timeout", Names: append([]NameTry{{"two\nlines", NameSilent}, {"<b>", NameSilent}}, names...), Texts: "<b 0d0a>"},
		{Way: "cdn", Form: "decoy", Why: "timeout", Names: []NameTry{{"as-dns", NameSilent}, {"a.example.test", NameAnswered}}, Texts: texts},
	}}); err != nil {
		t.Fatal(err)
	}
	a.Close()
	<-done
	want := []Try{
		{Way: "xhttp", Form: "h3-own", Port: 443, OK: true, Names: names, Texts: texts},
		{Way: "quic", Form: "own", Why: "timeout", Names: names},
		{Way: "cdn", Form: "decoy", Why: "timeout", Names: []NameTry{{"a.example.test", ""}}},
	}
	if !reflect.DeepEqual(got.Tries, want) {
		t.Errorf("came as %+v, want %+v", got.Tries, want)
	}
}

// What a server gives to go first is told with how its ways did; where all that is more
// than a client is told, it is the networks the fewest tries came from that are left out.
func TestHintsWithPacketsOfItsOwn(t *testing.T) {
	ask := func(h Hints) (Hints, error) {
		t.Helper()
		a, b := net.Pipe()
		s := &Server{Hints: func(context.Context) Hints { return h }}
		go func() { s.Handle(context.Background(), b); b.Close() }()
		defer a.Close()
		a.SetDeadline(time.Now().Add(5 * time.Second))
		return AskHints(a)
	}
	long := "<b " + strings.Repeat("ab", firsts.MostBytes) + ">"
	given := &firsts.Given{All: []firsts.Beginning{{Name: "a", Packets: []string{long, long, long}}}, By: map[string][]firsts.Beginning{"432-11": {{Name: "b", Packets: []string{long, long}}}}}
	if err := given.Validate(); err != nil {
		t.Fatal(err)
	}
	h := Hints{You: Place{Country: "IR"}, Firsts: given, Networks: map[string][]WayDid{"IR": {{Way: "tls", Form: "whole", Port: 443, OK: 3}}}}
	if got, err := ask(h); err != nil || !reflect.DeepEqual(got, h) {
		t.Errorf("%+v, %v", got, err)
	}
	for n := range 64 {
		var ways []WayDid
		for k := range 12 {
			ways = append(ways, WayDid{Way: "xhttp", Form: "disorder", Port: 40000 + k, OK: 100 * n, Failed: 1000, MS: 10000, RecentOK: 1000, RecentFailed: 1000})
		}
		h.Networks[fmt.Sprintf("AS%d", 4200000000+n)] = ways
	}
	got, err := ask(h)
	if err != nil || !reflect.DeepEqual(got.Firsts, given) || got.You != h.You {
		t.Fatalf("with many networks: %v, %+v", err, got.You)
	}
	if n := len(got.Networks); n < 32 || n >= len(h.Networks) {
		t.Errorf("%d networks of %d are told", n, len(h.Networks))
	}
	if _, told := got.Networks["AS4200000063"]; !told || got.Networks["IR"] != nil || got.Networks["AS4200000000"] != nil {
		t.Error("those with the most tries are not the ones told")
	}
}

func TestReportKeepsTheLastTries(t *testing.T) {
	var r Report
	for i := range maxTries + 5 {
		r.Tries = append(r.Tries, Try{Way: "tls", Port: i + 1})
	}
	a, b := net.Pipe()
	got := make(chan Report, 1)
	s := &Server{Report: func(_ context.Context, r Report) bool { got <- r; return true }}
	go func() { s.Handle(context.Background(), b); b.Close() }()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	if err := SendReport(a, r); err != nil {
		t.Fatal(err)
	}
	a.Close()
	kept := <-got
	if len(kept.Tries) != maxTries || kept.Tries[0].Port != 6 {
		t.Errorf("kept %d tries, from port %d", len(kept.Tries), kept.Tries[0].Port)
	}
}
