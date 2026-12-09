// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"errors"
	"net/netip"
	"testing"
)

func TestParseResolver(t *testing.T) {
	cases := []struct {
		in   string
		want Endpoint
		str  string
	}{
		{"8.8.8.8", Endpoint{SchemeUDP, netip.MustParseAddrPort("8.8.8.8:53"), "", ""}, "8.8.8.8:53"},
		{" udp://1.2.3.4:5353 ", Endpoint{SchemeUDP, netip.MustParseAddrPort("1.2.3.4:5353"), "", ""}, "1.2.3.4:5353"},
		{"2001:db8::1", Endpoint{SchemeUDP, netip.MustParseAddrPort("[2001:db8::1]:53"), "", ""}, "[2001:db8::1]:53"},
		{"::ffff:1.2.3.4", Endpoint{SchemeUDP, netip.MustParseAddrPort("1.2.3.4:53"), "", ""}, "1.2.3.4:53"},
		{"tcp://1.2.3.4", Endpoint{SchemeTCP, netip.MustParseAddrPort("1.2.3.4:53"), "", ""}, "tcp://1.2.3.4:53"},
		{"tcp://[2001:db8::1]:5353", Endpoint{SchemeTCP, netip.MustParseAddrPort("[2001:db8::1]:5353"), "", ""}, "tcp://[2001:db8::1]:5353"},

		{"tls://1.1.1.1", Endpoint{SchemeTLS, netip.MustParseAddrPort("1.1.1.1:853"), "", ""}, "tls://1.1.1.1"},
		{"tls://1.1.1.1:8853/", Endpoint{SchemeTLS, netip.MustParseAddrPort("1.1.1.1:8853"), "", ""}, "tls://1.1.1.1:8853"},
		{"tls://[2001:db8::1]", Endpoint{SchemeTLS, netip.MustParseAddrPort("[2001:db8::1]:853"), "", ""}, "tls://[2001:db8::1]"},
		{"tls://DNS.Example.#192.0.2.1", Endpoint{SchemeTLS, netip.MustParseAddrPort("192.0.2.1:853"), "dns.example", ""}, "tls://dns.example#192.0.2.1"},
		{"tls://dns.example:8853#2001:db8::1", Endpoint{SchemeTLS, netip.MustParseAddrPort("[2001:db8::1]:8853"), "dns.example", ""}, "tls://dns.example:8853#2001:db8::1"},
		// A certificate for one address, served from another.
		{"tls://1.1.1.1#1.0.0.1", Endpoint{SchemeTLS, netip.MustParseAddrPort("1.0.0.1:853"), "1.1.1.1", ""}, "tls://1.1.1.1#1.0.0.1"},
		{"tls://1.1.1.1#1.1.1.1", Endpoint{SchemeTLS, netip.MustParseAddrPort("1.1.1.1:853"), "", ""}, "tls://1.1.1.1"},

		{"https://1.1.1.1", Endpoint{SchemeHTTPS, netip.MustParseAddrPort("1.1.1.1:443"), "", "/dns-query"}, "https://1.1.1.1/dns-query"},
		{"https://1.1.1.1/dns-query", Endpoint{SchemeHTTPS, netip.MustParseAddrPort("1.1.1.1:443"), "", "/dns-query"}, "https://1.1.1.1/dns-query"},
		{"https://[2001:db8::1]:8443/q", Endpoint{SchemeHTTPS, netip.MustParseAddrPort("[2001:db8::1]:8443"), "", "/q"}, "https://[2001:db8::1]:8443/q"},
		{"https://dns.example/abc/dns-query?id=7#192.0.2.1", Endpoint{SchemeHTTPS, netip.MustParseAddrPort("192.0.2.1:443"), "dns.example", "/abc/dns-query?id=7"}, "https://dns.example/abc/dns-query?id=7#192.0.2.1"},
		{"https://dns.example:8443#192.0.2.1", Endpoint{SchemeHTTPS, netip.MustParseAddrPort("192.0.2.1:8443"), "dns.example", "/dns-query"}, "https://dns.example:8443/dns-query#192.0.2.1"},
		{"https://xn--e1afmkfd.example/a%20b?x=%20#192.0.2.1", Endpoint{SchemeHTTPS, netip.MustParseAddrPort("192.0.2.1:443"), "xn--e1afmkfd.example", "/a%20b?x=%20"}, "https://xn--e1afmkfd.example/a%20b?x=%20#192.0.2.1"},
		{"https://[::ffff:1.2.3.4]/q#1.2.3.4", Endpoint{SchemeHTTPS, netip.MustParseAddrPort("1.2.3.4:443"), "", "/q"}, "https://1.2.3.4/q"},
	}
	for _, tc := range cases {
		got, err := ParseResolver(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseResolver(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
			continue
		}
		if got.String() != tc.str {
			t.Errorf("ParseResolver(%q).String() = %q, want %q", tc.in, got.String(), tc.str)
		}
		again, err := ParseResolver(got.String())
		if err != nil || again != got {
			t.Errorf("ParseResolver(%q) = %+v, %v; want it to read back as %+v", got.String(), again, err, got)
		}
	}

	bad := []string{
		"", "dns.google", "1.2.3.4:0", "udp://", "udp://dns.example", "tcp://dns.example:53",
		"doh://1.1.1.1/dns-query", "http://1.1.1.1/dns-query",
		"tls://dns.example",             // no address
		"https://dns.example/dns-query", // no address
		"tls://dns.example#one.example", // not an address
		"tls://1.1.1.1/path", "tls://1.1.1.1?x=1", "tls://user@1.1.1.1", "tls://1.1.1.1:0", "tls://1.1.1.1:99999",
		"https://", "https:///dns-query", "https://%zz/",
		"tls://[fe80::1%25eth0]", "tls://dns.example#fe80::1%25eth0", // zones do not survive a URL
		"https://пример.example/dns-query#192.0.2.1", // not in ASCII form
		"tls://dns..example#192.0.2.1", "tls://dns.exa mple#192.0.2.1",
		"https://dns.example/dns-query?q=a b#192.0.2.1", // not percent-encoded
	}
	for _, in := range bad {
		if e, err := ParseResolver(in); !errors.Is(err, ErrBadResolver) {
			t.Errorf("ParseResolver(%q) = %+v, %v; want ErrBadResolver", in, e, err)
		}
	}
}

func TestSchemeDefaultPort(t *testing.T) {
	for s, want := range map[Scheme]uint16{SchemeUDP: 53, SchemeTCP: 53, SchemeTLS: 853, SchemeHTTPS: 443, "quic": 0} {
		if got := s.DefaultPort(); got != want {
			t.Errorf("%s: port %d, want %d", s, got, want)
		}
	}
}

// FuzzParseResolver checks that whatever ParseResolver accepts is printed
// in a form that reads back as the same resolver.
func FuzzParseResolver(f *testing.F) {
	for _, seed := range []string{
		"8.8.8.8", "[2001:db8::1]:53", "udp://1.2.3.4:5353", "tcp://1.2.3.4", "tls://1.1.1.1:8853/",
		"tls://dns.example#192.0.2.1", "https://dns.example/abc/dns-query?id=7#192.0.2.1",
		"https://[2001:db8::1]:8443/q", "tls://1.1.1.1#1.0.0.1", "https://a.example/%2F?x=%20#::1",
		"tls://[fe80::1%25eth0]", "fe80::1%eth0", "https://a.example/a b?c d#1.1.1.1", "tls://[::ffff:1.2.3.4]#1.2.3.4",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		e, err := ParseResolver(s)
		if err != nil {
			return
		}
		if !e.Addr.IsValid() || e.Addr.Port() == 0 {
			t.Fatalf("ParseResolver(%q) = %+v: no usable address", s, e)
		}
		again, err := ParseResolver(e.String())
		if err != nil || again != e {
			t.Fatalf("ParseResolver(%q) = %+v prints as %q, which reads back as %+v, %v", s, e, e.String(), again, err)
		}
	})
}
