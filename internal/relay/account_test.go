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

// Asked for bytes, a server sends FillSize where it allows it, says "not
// allowed" where it does not, and "command not supported" where it has no
// say.
func TestFill(t *testing.T) {
	for _, tc := range []struct {
		name string
		fill func(context.Context) bool
		want int64
		code transport.DialCode
	}{
		{"allowed", func(context.Context) bool { return true }, FillSize, transport.DialOK},
		{"not now", func(context.Context) bool { return false }, 0, transport.DialNotAllowed},
		{"no say", nil, 0, transport.DialCommandNotSupported},
	} {
		a, b := net.Pipe()
		s := &Server{Fill: tc.fill}
		go func() { s.Handle(context.Background(), b); b.Close() }()
		a.SetDeadline(time.Now().Add(5 * time.Second))
		got, err := AskFill(a)
		a.Close()
		if got != tc.want || transport.CodeOf(err) != tc.code {
			t.Errorf("%s: %d came, %v", tc.name, got, err)
		}
	}
}
