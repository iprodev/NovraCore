// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/dnswire"
)

// itselfOf is what the DNS way of a user's link says of asking the server itself.
func itselfOf(t *testing.T, p config.Profile) carrier.ItselfConfig {
	t.Helper()
	for _, c := range p.Chains {
		if c.Carrier.Type == carrier.DNSName {
			_, its := discover.SplitItself(c)
			return its
		}
	}
	t.Fatal("the link has no DNS way")
	return carrier.ItselfConfig{}
}

// Links say where the server is asked itself: at the address its DNS way listens on, or that
// the file says, or another way of its has; not where it is behind a CDN alone, unless that
// is set, nor where it is turned off.
func TestLinksSayWhereTheServerIsAskedItself(t *testing.T) {
	yes, no := true, false
	dns := Inbound{Type: InboundDNS, Zone: "t.example.test"}
	straight := func(address string) Inbound {
		return Inbound{Type: InboundScrambled, Listen: ":2222", Address: address, Secret: strings.Repeat("0123456789abcdef", 2)}
	}
	cdn := Inbound{Type: InboundCDN, Host: "cdn.example.test", Path: "/secret-path-0123456789"}
	with := func(in Inbound, edit func(in *Inbound)) Inbound { edit(&in); return in }
	for _, c := range []struct {
		name string
		f    File
		self string
		want string
	}{
		{"the file's address", File{Address: "203.0.113.7", Inbounds: []Inbound{straight("vpn.example.test"), dns}}, "", "203.0.113.7:53"},
		{"the way's own", File{Address: "203.0.113.7", Inbounds: []Inbound{straight("vpn.example.test"), with(dns, func(in *Inbound) { in.Listen = "203.0.113.9:53" })}}, "", "203.0.113.9:53"},
		{"listening behind", File{Address: "203.0.113.7", Inbounds: []Inbound{straight("vpn.example.test"), with(dns, func(in *Inbound) { in.Listen = "10.0.0.5:53" })}}, "", "203.0.113.7:53"},
		{"another way's", File{Inbounds: []Inbound{dns, straight("203.0.113.8:2222")}}, "", "203.0.113.8:53"},
		{"over IPv6", File{Address: "2001:db8::7", Inbounds: []Inbound{straight("vpn.example.test"), dns}}, "", "[2001:db8::7]:53"},
		{"a name, the machine's address known", File{Address: "vpn.example.test", Inbounds: []Inbound{straight("vpn.example.test"), dns}}, "203.0.113.10", "203.0.113.10:53"},
		{"a name, and no address known", File{Address: "vpn.example.test", Inbounds: []Inbound{straight("vpn.example.test"), dns}}, "", "invalid AddrPort"},
		{"behind a CDN alone", File{Address: "203.0.113.7", Inbounds: []Inbound{cdn, dns}}, "", "invalid AddrPort"},
		{"behind a CDN alone, the other way off", File{Address: "203.0.113.7", Inbounds: []Inbound{cdn, with(straight("203.0.113.7"), func(in *Inbound) { in.Disabled = true }), dns}}, "", "invalid AddrPort"},
		{"behind a CDN alone, turned on", File{Address: "203.0.113.7", Inbounds: []Inbound{cdn, with(dns, func(in *Inbound) { in.Direct = &yes })}}, "", "203.0.113.7:53"},
		{"turned off", File{Address: "203.0.113.7", Inbounds: []Inbound{straight("203.0.113.7"), with(dns, func(in *Inbound) { in.Direct = &no })}}, "", "invalid AddrPort"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := c.f
			if err := f.Validate(); err != nil {
				t.Fatal(err)
			}
			if c.self != "" {
				f.self = netip.MustParseAddr(c.self)
			}
			alice, _ := NewUser("alice")
			f.Users = []User{alice}
			p, err := UserProfile(&f, make([]byte, 32), nil, nil, &f.Users[0])
			if err != nil {
				t.Fatal(err)
			}
			link, err := config.EncodeLink(p)
			if err != nil {
				t.Fatal(err)
			}
			if p, err = config.DecodeLink(link); err != nil {
				t.Fatal(err)
			}
			its := itselfOf(t, p)
			if its.Addr.String() != c.want {
				t.Errorf("asked itself at %v, want %s", its.Addr, c.want)
			}
			if its.Addr.IsValid() && !slices.Equal(its.Names, hellos.DNSNames()) {
				t.Errorf("under %v", its.Names)
			}
			// The names the file has, for clients to ask it under.
			f.CDN.DNS = []string{"a.example", "b.example"}
			if p, err = UserProfile(&f, make([]byte, 32), nil, nil, &f.Users[0]); err != nil {
				t.Fatal(err)
			}
			if its := itselfOf(t, p); its.Addr.IsValid() && !slices.Equal(its.Names, f.CDN.DNS) {
				t.Errorf("under %v, of the file", its.Names)
			}
			if raw, _ := json.Marshal(p); strings.Contains(string(raw), `"dns":[`) {
				t.Errorf("the names are given twice: %s", raw)
			}
		})
	}
}

// asked asks the server at addr for name in type typ, and says what it answers.
func asked(t *testing.T, addr string, query []byte) dnsmessage.Header {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(query); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// The server answers the tunnel's queries under the names links have, and refuses every
// other under them; the names, and whether it does so at all, are the owner's to change, and
// no way stops for it.
func TestTheServerAskedItself(t *testing.T) {
	ts := startServer(t, nil)
	var at string
	n := 0
	for i, in := range ts.File().Inbounds {
		if in.Type == InboundDNS {
			at, n = in.Listen, i+1
		}
	}
	under := func(name string) dnsmessage.RCode {
		t.Helper()
		z, err := dnswire.ParseZone(name)
		if err != nil {
			t.Fatal(err)
		}
		q, err := dnswire.ProbeQuery(z, dnswire.Native, dnswire.RecordTXT)
		if err != nil {
			t.Fatal(err)
		}
		return asked(t, at, q).RCode
	}
	plain := func(name string, typ dnsmessage.Type) dnsmessage.Header {
		t.Helper()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
		q, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return asked(t, at, q)
	}
	for _, name := range hellos.DNSNames() {
		if r := under(name); r != dnsmessage.RCodeSuccess {
			t.Errorf("the tunnel's query under %s: %v", name, r)
		}
		for _, other := range []string{name + ".", "www." + name + ".", "_dmarc." + name + "."} {
			for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeTXT, dnsmessage.TypeNS} {
				if h := plain(other, typ); h.RCode != dnsmessage.RCodeRefused || h.Authoritative {
					t.Errorf("%s %v: %+v", other, typ, h)
				}
			}
		}
	}
	if r := under("a.example"); r != dnsmessage.RCodeRefused {
		t.Errorf("under a name that is not among them: %v", r)
	}

	// It is on as a way of the server's reaches it straight, and shown.
	var ways []WayView
	if _, err := ts.call("GET", "/api/inbounds", nil, &ways); err != nil || ways[n-1].Direct == nil || !ways[n-1].Direct.On {
		t.Fatalf("shown: %v %+v", err, ways)
	}
	if ways[0].Direct != nil {
		t.Errorf("shown of a way that is not DNS: %+v", ways[0].Direct)
	}

	// Names of the owner's.
	var g hellos.Given
	if _, err := ts.call("PUT", "/api/cdn", hellos.Given{DNS: []string{"a.example"}}, &g); err != nil || !slices.Equal(g.DNS, []string{"a.example"}) {
		t.Fatalf("the names: %v %+v", err, g)
	}
	if r := under("a.example"); r != dnsmessage.RCodeSuccess {
		t.Errorf("under the owner's name: %v", r)
	}
	if r := under(hellos.DNSNames()[0]); r != dnsmessage.RCodeSuccess {
		t.Errorf("under one links had before: %v", r)
	}
	if code, _ := ts.call("PUT", "/api/cdn", hellos.Given{DNS: []string{"not a name"}}, nil); code != http.StatusBadRequest {
		t.Errorf("a name that is none: %d", code)
	}

	// Off, and on again; the way goes on as it was.
	link, _ := ts.User("alice")
	ch, err := connect(t, link.Link, wayIn(t, link.Link, "dns"))
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	off, on := false, true
	var w WayView
	if _, err := ts.call("PATCH", "/api/inbounds/"+string(rune('0'+n)), ChangeWayRequest{Direct: &off}, &w); err != nil || w.Direct == nil || w.Direct.On {
		t.Fatalf("turned off: %v %+v", err, w.Direct)
	}
	if r := under("a.example"); r != dnsmessage.RCodeRefused {
		t.Errorf("under a name once it is off: %v", r)
	}
	if r := under("t.novra.test"); r != dnsmessage.RCodeSuccess {
		t.Errorf("under the tunnel's own: %v", r)
	}
	srv, body := payloadServer(t, 100<<10)
	if got, err := fetch(t, ch, srv.URL); err != nil || len(got) != len(body) {
		t.Errorf("the connection there was: %d bytes, %v", len(got), err)
	}
	if _, err := ts.call("PATCH", "/api/inbounds/"+string(rune('0'+n)), ChangeWayRequest{Direct: &on}, &w); err != nil || !w.Direct.On {
		t.Fatalf("turned on: %v %+v", err, w.Direct)
	}
	if r := under("a.example"); r != dnsmessage.RCodeSuccess {
		t.Errorf("under a name once it is on again: %v", r)
	}
	if code, _ := ts.call("PATCH", "/api/inbounds/1", ChangeWayRequest{Direct: &on}, nil); code != http.StatusBadRequest {
		t.Errorf("turned on for a way that is not DNS: %d", code)
	}
}

// wayIn is the first chain of a link whose carrier is of the kind named.
func wayIn(t *testing.T, link, kind string) int {
	t.Helper()
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(p.Chains, func(c config.Chain) bool { return c.Carrier.Type == kind })
	if i < 0 {
		t.Fatalf("the link has no way over %s", kind)
	}
	return i
}

// The machine's own address: one of its interfaces', if that is public, else what the name
// it is reached at points to, which is looked up beside.
func TestTheMachinesOwnAddress(t *testing.T) {
	var asks atomic.Int64
	m := &machineAddress{
		interfaces: func() []string { return []string{"10.0.0.5", "100.64.1.2", "203.0.113.4"} },
		lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
			asks.Add(1)
			if name != "vpn.example.test" {
				return nil, errors.New("no such name")
			}
			return []netip.Addr{netip.MustParseAddr("2001:db8::5"), netip.MustParseAddr("::ffff:203.0.113.5")}, nil
		},
	}
	if a := m.address("vpn.example.test"); a.String() != "203.0.113.4" || asks.Load() != 0 {
		t.Errorf("%v, %d names asked for", a, asks.Load())
	}
	m.interfaces = func() []string { return []string{"10.0.0.5", ""} }
	if a := m.address("vpn.example.test"); a.IsValid() {
		t.Errorf("%v before the name was looked up", a)
	}
	for end := time.Now().Add(3 * time.Second); !m.address("vpn.example.test").IsValid() && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	if a := m.address("vpn.example.test"); a.String() != "203.0.113.5" || asks.Load() != 1 {
		t.Errorf("%v, %d names asked for", a, asks.Load())
	}
	if a := m.address("other.example.test"); a.IsValid() {
		t.Errorf("%v for another name", a)
	}
	if a := m.address(""); a.IsValid() {
		t.Errorf("%v for none", a)
	}
}
