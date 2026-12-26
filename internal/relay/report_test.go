// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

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
