// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
)

func TestAddressWireRoundTrip(t *testing.T) {
	for _, in := range []string{"1.2.3.4:80", "[2001:db8::7]:443", "example.com:5222"} {
		a, err := ParseAddress(in)
		if err != nil {
			t.Fatal(err)
		}
		b := AppendAddress(nil, a)
		got, err := ReadAddress(bytes.NewReader(b))
		if err != nil || got != a {
			t.Errorf("%s: round trip gave %v, %v (wire % x)", in, got, err, b)
		}
	}
}

func TestReadAddressRejects(t *testing.T) {
	tests := map[string][]byte{
		"unknown type": {9, 1, 2, 3, 4, 0, 80},
		"short ipv4":   {AddrTypeIPv4, 1, 2},
		"zero port":    {AddrTypeIPv4, 1, 2, 3, 4, 0, 0},
		"bad domain":   append([]byte{AddrTypeDomain, 4}, []byte("a..b\x00\x50")...),
		"empty":        {},
	}
	for name, b := range tests {
		if _, err := ReadAddress(bytes.NewReader(b)); err == nil {
			t.Errorf("%s: ReadAddress accepted % x", name, b)
		}
	}
}

func TestCodeOf(t *testing.T) {
	tests := []struct {
		err  error
		want DialCode
	}{
		{nil, DialOK},
		{&DialError{Code: DialNotAllowed}, DialNotAllowed},
		{fmt.Errorf("wrapped: %w", &DialError{Code: DialConnectionRefused}), DialConnectionRefused},
		{&net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}, DialHostUnreachable},
		{context.DeadlineExceeded, DialTimeout},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, DialConnectionRefused},
		{&net.OpError{Op: "dial", Err: syscall.ENETUNREACH}, DialNetworkUnreachable},
		{errors.New("something else"), DialGeneralFailure},
	}
	for _, tt := range tests {
		if got := CodeOf(tt.err); got != tt.want {
			t.Errorf("CodeOf(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
	if s := DialCode(42).String(); s != "code 42" {
		t.Errorf("unknown code String() = %q", s)
	}
}
