// SPDX-License-Identifier: AGPL-3.0-or-later

package scan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/dnswire"
)

// startTunnelServer runs only the DNS side of a tunnel server, on UDP and
// TCP, and returns both as resolvers.
func startTunnelServer(t *testing.T, zone dnswire.Zone) (udp, tcp carrier.Endpoint) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := dnswire.NewServer(conn, dnswire.ServerConfig{
		Zone: zone, Profile: dnswire.Native, ResponseDelay: 50 * time.Millisecond, Listener: ln,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return carrier.Endpoint{Scheme: carrier.SchemeUDP, Addr: conn.LocalAddr().(*net.UDPAddr).AddrPort()},
		carrier.Endpoint{Scheme: carrier.SchemeTCP, Addr: ln.Addr().(*net.TCPAddr).AddrPort()}
}

// fakeResolver answers each query with handle's result, or not at all
// when it returns nil.
func fakeResolver(t *testing.T, handle func([]byte) []byte) carrier.Endpoint {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func() {
				if resp := handle(q); resp != nil {
					c.WriteTo(resp, from)
				}
			}()
		}
	}()
	t.Cleanup(func() { c.Close() })
	return carrier.Endpoint{Scheme: carrier.SchemeUDP, Addr: c.LocalAddr().(*net.UDPAddr).AddrPort()}
}

// forwarder behaves like a recursive resolver: names in the zone go to the
// tunnel server, every other name does not exist.
func forwarder(to carrier.Endpoint) func([]byte) []byte {
	client := carrier.NewClient(to, carrier.Options{})
	return func(q []byte) []byte {
		if !strings.HasSuffix(strings.ToLower(queryName(q)), ".t.example.com.") {
			return reply(q, dnsmessage.RCodeNameError, netip.Addr{})
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		resp, _, err := client.Exchange(ctx, q)
		if err != nil {
			return nil
		}
		return resp
	}
}

// reply answers q with rcode and, if a is valid, one A record.
func reply(q []byte, rcode dnsmessage.RCode, a netip.Addr) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RCode: rcode})
	b.StartQuestions()
	b.Question(question)
	if a.IsValid() {
		b.StartAnswers()
		b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a.As4()})
	}
	msg, _ := b.Finish()
	return msg
}

func queryType(q []byte) dnsmessage.Type {
	var p dnsmessage.Parser
	p.Start(q)
	question, _ := p.Question()
	return question.Type
}

func queryName(q []byte) string {
	var p dnsmessage.Parser
	p.Start(q)
	question, _ := p.Question()
	return question.Name.String()
}

func TestScan(t *testing.T) {
	zone, _ := dnswire.ParseZone("t.example.com")
	server, serverTCP := startTunnelServer(t, zone)

	good := fakeResolver(t, forwarder(server))
	shortOnly := fakeResolver(t, func(q []byte) []byte {
		if len(queryName(q)) > 150 {
			return reply(q, dnsmessage.RCodeFormatError, netip.Addr{})
		}
		return forwarder(server)(q)
	})
	hijacker := fakeResolver(t, func(q []byte) []byte {
		return reply(q, dnsmessage.RCodeSuccess, netip.MustParseAddr("10.10.34.34"))
	})
	// Carries the tunnel, but answers names that do not exist.
	adInjector := fakeResolver(t, func(q []byte) []byte {
		if strings.HasSuffix(queryName(q), ".invalid.") {
			return reply(q, dnsmessage.RCodeSuccess, netip.MustParseAddr("10.10.34.35"))
		}
		return forwarder(server)(q)
	})
	silent := fakeResolver(t, func([]byte) []byte { return nil })
	elsewhere := fakeResolver(t, func(q []byte) []byte { return reply(q, dnsmessage.RCodeNameError, netip.Addr{}) })

	// Like resolvers that keep IPv6 addresses from clients on IPv4: fine
	// for a tunnel with TXT answers, useless for one with AAAA answers.
	noAAAA := fakeResolver(t, func(q []byte) []byte {
		resp := forwarder(server)(q)
		if queryType(q) == dnsmessage.TypeAAAA {
			return reply(q, dnsmessage.RCodeSuccess, netip.Addr{})
		}
		return resp
	})
	for record, usable := range map[dnswire.Record]bool{dnswire.RecordTXT: true, dnswire.RecordAAAA: false} {
		Scan(context.Background(), []carrier.Endpoint{noAAAA, good},
			Options{Zone: zone, Profile: dnswire.Native, Timeout: 500 * time.Millisecond, Record: record},
			func(r Result) {
				if want := usable || r.Resolver == good; r.Usable() != want {
					t.Errorf("%s answers through %s: usable %v, want %v (%v)", record, r.Resolver, r.Usable(), want, r.Err)
				}
			})
	}

	// Over TCP: the tunnel server itself, and a port nothing listens on.
	refusing := carrier.Endpoint{Scheme: carrier.SchemeTCP, Addr: netip.MustParseAddrPort("127.0.0.1:1")}

	got := map[carrier.Endpoint]Result{}
	Scan(context.Background(),
		[]carrier.Endpoint{good, shortOnly, hijacker, adInjector, silent, elsewhere, serverTCP, refusing},
		Options{Zone: zone, Profile: dnswire.Native, Timeout: 500 * time.Millisecond},
		func(r Result) { got[r.Resolver] = r })

	if len(got) != 8 {
		t.Fatalf("got %d results", len(got))
	}
	if r := got[serverTCP]; !r.Usable() || r.Hijacks || r.RTT <= 0 || r.Err != nil {
		t.Errorf("resolver over TCP: %+v", r)
	}
	if r := got[refusing]; r.Reachable || !errors.Is(r.Err, ErrUnreachable) || !strings.Contains(r.Err.Error(), "refused") {
		t.Errorf("resolver refusing TCP connections: %+v", r)
	}
	if r := got[good]; !r.Usable() || r.Hijacks || r.RTT <= 0 || r.Err != nil {
		t.Errorf("good resolver: %+v", r)
	}
	if r := got[shortOnly]; r.Usable() || !r.Reachable || !errors.Is(r.Err, ErrLongNames) {
		t.Errorf("short-name resolver: %+v", r)
	}
	// The same resolver carries a stealth tunnel, whose names are shorter.
	Scan(context.Background(), []carrier.Endpoint{shortOnly},
		Options{Zone: zone, Profile: dnswire.Native, Timeout: 500 * time.Millisecond, Stealth: true},
		func(r Result) {
			if !r.Usable() {
				t.Errorf("short-name resolver, stealth: %+v", r)
			}
		})
	if r := got[hijacker]; r.Usable() || !errors.Is(r.Err, ErrTunnel) || !r.Reachable {
		t.Errorf("hijacking resolver: %+v", r)
	}
	if r := got[adInjector]; !r.Usable() || !r.Hijacks {
		t.Errorf("ad-injecting resolver: %+v", r)
	}
	if r := got[silent]; r.Usable() || !errors.Is(r.Err, ErrUnreachable) || !strings.Contains(r.Err.Error(), "no answer") {
		t.Errorf("silent resolver: %+v", r)
	}
	if r := got[elsewhere]; r.Reachable || !strings.Contains(r.Err.Error(), "NameError") {
		t.Errorf("resolver that cannot reach the zone: %+v", r)
	}
}

func TestParseTargets(t *testing.T) {
	in := `
# Some resolvers
1.1.1.1, 8.8.8.8:5353  # two on one line
udp://9.9.9.9:53   1.1.1.1
10.0.0.0/30
2001:db8::/126
tcp://9.9.9.9 tcp://10.1.0.0/30
tls://10.2.0.0/31
tls://dns.example#9.9.9.9
https://dns.example/dns-query#9.9.9.9
https://10.3.0.0/24
`
	got, err := ParseTargets(strings.NewReader(in), 100)
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, a := range got {
		s = append(s, a.String())
	}
	want := "1.1.1.1:53 8.8.8.8:5353 9.9.9.9:53 10.0.0.1:53 10.0.0.2:53 " +
		"[2001:db8::]:53 [2001:db8::1]:53 [2001:db8::2]:53 [2001:db8::3]:53 " +
		"tcp://9.9.9.9:53 tcp://10.1.0.1:53 tcp://10.1.0.2:53 " +
		"tls://10.2.0.0 tls://10.2.0.1 " +
		"tls://dns.example#9.9.9.9 https://dns.example/dns-query#9.9.9.9 " +
		"https://10.3.0.0/24" // a path, not a range
	if strings.Join(s, " ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(s, " "), want)
	}

	for _, bad := range []string{"not-an-ip", "1.2.3.0/33", "doh://x/q", "tcp://1.2.3.0/33", "quic://10.0.0.0/30", "8.8.8.8#google"} {
		if _, err := ParseTargets(strings.NewReader(bad), 100); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := ParseTargets(strings.NewReader("10.0.0.0/16"), 1000); !errors.Is(err, ErrTooMany) {
		t.Errorf("a /16 within a limit of 1000: %v", err)
	}
	if got, err := ParseTargets(strings.NewReader("10.0.0.0/22"), 1024); err != nil || len(got) != 1022 {
		t.Errorf("/22: %d addresses, %v", len(got), err)
	}
}
