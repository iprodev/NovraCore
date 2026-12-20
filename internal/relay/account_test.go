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

// Asked for so many bytes, the server sends that many, and no more than
// MaxFill.
func TestFill(t *testing.T) {
	for _, tc := range []struct{ ask, want int }{{64 << 10, 64 << 10}, {0, 0}, {2 * MaxFill, MaxFill}} {
		a, b := net.Pipe()
		s := &Server{}
		go func() { s.Handle(context.Background(), b); b.Close() }()
		a.SetDeadline(time.Now().Add(5 * time.Second))
		got, err := AskFill(a, tc.ask)
		a.Close()
		if err != nil || got != int64(min(tc.want, MaxFill)) {
			t.Errorf("asked for %d: %d came, %v", tc.ask, got, err)
		}
	}
}
