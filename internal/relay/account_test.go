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

func TestAccount(t *testing.T) {
	exp := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		account func(context.Context) (Account, bool)
		want    Account
		code    transport.DialCode
	}{
		{"kept", func(context.Context) (Account, bool) {
			return Account{Name: "hemn", Up: 1, Down: 2, Quota: 50e9, Expires: exp}, true
		}, Account{Name: "hemn", Up: 1, Down: 2, Quota: 50e9, Expires: exp}, transport.DialOK},
		{"what the app is not to show", func(context.Context) (Account, bool) {
			return Account{Name: "hemn", Expires: exp, Hide: []string{HideVolume}}, true
		}, Account{Name: "hemn", Expires: exp, Hide: []string{HideVolume}}, transport.DialOK},
		{"none to tell", func(context.Context) (Account, bool) { return Account{}, false }, Account{}, transport.DialNotAllowed},
		{"no accounts", nil, Account{}, transport.DialCommandNotSupported},
	} {
		a, b := net.Pipe()
		s := &Server{Account: tc.account}
		go func() { s.Handle(context.Background(), b); b.Close() }()
		a.SetDeadline(time.Now().Add(5 * time.Second))
		got, err := AskAccount(a)
		a.Close()
		if transport.CodeOf(err) != tc.code || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, %v", tc.name, got, err)
		}
	}
}

// Asked for the user's ways, a server is told the tag of those the client
// has, and answers with the link, with nothing where they are the same, or
// with why it does not.
func TestWays(t *testing.T) {
	long := "novra://" + strings.Repeat("a", 40000)
	for _, tc := range []struct {
		name string
		ways func(context.Context, []byte) (string, error)
		want string
		code transport.DialCode
	}{
		{"others", func(context.Context, []byte) (string, error) { return long, nil }, long, transport.DialOK},
		{"the same", func(_ context.Context, tag []byte) (string, error) {
			if string(tag) != "the tag" {
				return "another tag came: " + string(tag), nil
			}
			return "", nil
		}, "", transport.DialOK},
		{"no user", func(context.Context, []byte) (string, error) {
			return "", &transport.DialError{Code: transport.DialNotAllowed}
		}, "", transport.DialNotAllowed},
		{"too long", func(context.Context, []byte) (string, error) { return strings.Repeat("a", 70000), nil }, "", transport.DialGeneralFailure},
		{"no say", nil, "", transport.DialCommandNotSupported},
	} {
		a, b := net.Pipe()
		s := &Server{Ways: tc.ways}
		go func() { s.Handle(context.Background(), b); b.Close() }()
		a.SetDeadline(time.Now().Add(5 * time.Second))
		got, err := AskWays(a, []byte("the tag"))
		a.Close()
		if got != tc.want || transport.CodeOf(err) != tc.code {
			t.Errorf("%s: %d letters, %v", tc.name, len(got), err)
		}
	}
	if _, err := AskWays(nil, make([]byte, maxTag+1)); err == nil {
		t.Error("a tag too long was sent")
	}
}

// A report comes as it was sent, but for what makes no sense in it.
func TestAReportOfWhatBecameOfTheWays(t *testing.T) {
	var got Report
	a, b := net.Pipe()
	s := &Server{Report: func(_ context.Context, r Report) bool { got = r; return true }}
	go func() { s.Handle(context.Background(), b); b.Close() }()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	choked := Try{Way: "tls", Port: 443, OK: true, MS: 240, Fate: FateChoked, LivedMS: 900, Packets: []int{9, 10}, KB: []int{2, 13}}
	err := SendReport(a, Report{Engine: "v0.78.0", Tries: []Try{
		choked,
		{Way: "quic", OK: true, Fate: "splendid", LivedMS: -4, Packets: []int{1}, KB: []int{-1, 4}},
		{Way: "ssh", Why: "timeout", Fate: FateHealthy},
	}})
	a.Close()
	if err != nil {
		t.Fatal(err)
	}
	want := []Try{choked, {Way: "quic", OK: true}, {Way: "ssh", Why: "timeout"}}
	if !reflect.DeepEqual(got.Tries, want) {
		t.Errorf("came as %+v", got.Tries)
	}
}
