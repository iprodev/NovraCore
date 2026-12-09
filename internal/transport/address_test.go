// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestParseAddress(t *testing.T) {
	tests := []struct {
		in       string
		wantHost string
		wantPort uint16
		wantIP   bool
		wantErr  error
	}{
		{in: "1.2.3.4:53", wantHost: "1.2.3.4", wantPort: 53, wantIP: true},
		{in: "[2001:db8::1]:443", wantHost: "2001:db8::1", wantPort: 443, wantIP: true},
		{in: "[::ffff:1.2.3.4]:80", wantHost: "1.2.3.4", wantPort: 80, wantIP: true},
		{in: "Example.COM:443", wantHost: "example.com", wantPort: 443},
		{in: "t.example.com.:53", wantHost: "t.example.com", wantPort: 53},
		{in: "_dns.resolver.arpa:853", wantHost: "_dns.resolver.arpa", wantPort: 853},

		{in: "example.com", wantErr: ErrMissingPort},
		{in: "example.com:0", wantErr: ErrBadPort},
		{in: "example.com:65536", wantErr: ErrBadPort},
		{in: "example.com:http", wantErr: ErrBadPort},
		{in: ":443", wantErr: ErrBadHost},
		{in: "2001:db8::1:443", wantErr: ErrBadHost},
		{in: "[1.2.3.4]:443", wantErr: ErrBadHost},
		{in: "[fe80::1%eth0]:443", wantErr: ErrBadHost},
		{in: "[2001:db8::1:443", wantErr: ErrBadHost},
		{in: "-bad.example:443", wantErr: ErrBadHost},
		{in: "bad-.example:443", wantErr: ErrBadHost},
		{in: "a..b:443", wantErr: ErrBadHost},
		{in: "exa mple.com:443", wantErr: ErrBadHost},
		{in: "999.1.1.1:443", wantErr: ErrBadHost},
		{in: strings.Repeat("a", 64) + ".com:443", wantErr: ErrBadHost},
		{in: strings.Repeat("a.", 127) + "com:443", wantErr: ErrBadHost},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseAddress(tt.in)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("ParseAddress(%q) error = %v, want %v", tt.in, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseAddress(%q) unexpected error: %v", tt.in, err)
			}
			if got.Host() != tt.wantHost || got.Port() != tt.wantPort {
				t.Errorf("ParseAddress(%q) = %s:%d, want %s:%d",
					tt.in, got.Host(), got.Port(), tt.wantHost, tt.wantPort)
			}
			if _, isIP := got.IP(); isIP != tt.wantIP {
				t.Errorf("ParseAddress(%q) IP() ok = %v, want %v", tt.in, isIP, tt.wantIP)
			}
		})
	}
}

func TestAddressStringRoundTrip(t *testing.T) {
	for _, in := range []string{"1.2.3.4:53", "[2001:db8::1]:443", "example.com:8080"} {
		a, err := ParseAddress(in)
		if err != nil {
			t.Fatalf("ParseAddress(%q): %v", in, err)
		}
		if a.String() != in {
			t.Errorf("String() = %q, want %q", a.String(), in)
		}
		b, err := ParseAddress(a.String())
		if err != nil || b != a {
			t.Errorf("round trip of %q gave %v, %v", in, b, err)
		}
	}
}

func TestAddressFromAddrPort(t *testing.T) {
	a := AddressFromAddrPort(netip.MustParseAddrPort("[::ffff:10.0.0.1]:53"))
	ip, ok := a.IP()
	if !ok || !ip.Is4() || a.String() != "10.0.0.1:53" {
		t.Errorf("got %v (ip %v, ok %v), want 10.0.0.1:53 as IPv4", a, ip, ok)
	}
}

func TestAddressIsZero(t *testing.T) {
	if !(Address{}).IsZero() {
		t.Error("zero Address should report IsZero")
	}
	a, _ := ParseAddress("example.com:1")
	if a.IsZero() {
		t.Error("parsed Address should not report IsZero")
	}
}
