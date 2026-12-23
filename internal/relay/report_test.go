// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

func TestReport(t *testing.T) {
	sent := Report{Engine: "v0.40.0", OS: "android", Operator: "432-11", Tries: []Try{
		{Way: "reality", Port: 443, Why: "timeout"},
		{Way: "tls", Form: "pieces", Port: 8443, OK: true, MS: 640},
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
