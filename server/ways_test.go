// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/transport"
)

// testCA makes a certificate authority and a certificate it signs for
// names, as a CDN's edge has.
func testCA(t *testing.T, names ...string) (caPEM []byte, cert tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// freeUDPRange finds n UDP ports in a row free on the loopback.
func freeUDPRange(t *testing.T, n int) int {
	t.Helper()
	for range 50 {
		base := 30000 + mrand.IntN(30000)
		var open []net.PacketConn
		ok := true
		for p := base; p < base+n; p++ {
			pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
			if err != nil {
				ok = false
				break
			}
			open = append(open, pc)
		}
		for _, pc := range open {
			pc.Close()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free ports in a row")
	return 0
}

// withOptions returns a link's chain with its session's options changed.
func withOptions(t *testing.T, c config.Chain, change func(o map[string]any)) config.Chain {
	t.Helper()
	var o map[string]any
	if err := json.Unmarshal(c.Session.Options, &o); err != nil {
		t.Fatal(err)
	}
	change(o)
	raw, _ := json.Marshal(o)
	s := *c.Session
	s.Options = raw
	c.Session = &s
	return c
}

func build(t *testing.T, c config.Chain, d time.Duration) (*chain.Chain, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return chain.Build(ctx, builtin.Registry(), transport.Env{}, c)
}

// The ways of phase 2: reality, through a CDN, and over QUIC with its
// ports hopped over and its packets scrambled.
func TestTheWaysOfPhaseTwo(t *testing.T) {
	// The real site reality stands in front of.
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "the real site")
	}))
	_, siteCert := testCA(t, "www.target.test")
	site.TLS = &tls.Config{Certificates: []tls.Certificate{siteCert}}
	site.StartTLS()
	defer site.Close()

	realityPort, cdnPort := freePort(t, false), freePort(t, false)
	quicBase := freeUDPRange(t, 4)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundReality, Listen: fmt.Sprintf("127.0.0.1:%d", realityPort), Address: fmt.Sprintf("127.0.0.1:%d", realityPort),
				Target: strings.TrimPrefix(site.URL, "https://"), ServerNames: []string{"www.target.test"}},
			Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", cdnPort), Host: "cdn.novra.test", Path: "/a-secret-path"},
			Inbound{Type: InboundQUIC, Listen: fmt.Sprintf("127.0.0.1:%d", quicBase), Address: fmt.Sprintf("127.0.0.1:%d", quicBase),
				Name: "quic.novra.test", Ports: fmt.Sprintf("%d-%d", quicBase+1, quicBase+3)},
		)
	})

	// The CDN: TLS for the host, with a certificate an authority signed,
	// and the WebSocket passed on to the server over plain HTTP.
	caPEM, edgeCert := testCA(t, "cdn.novra.test")
	origin, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", cdnPort))
	edge := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(origin))
	edge.TLS = &tls.Config{Certificates: []tls.Certificate{edgeCert}}
	edge.StartTLS()
	defer edge.Close()

	dest, body := payloadServer(t, 1<<20)
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var ways []string
	for _, c := range p.Chains {
		ways = append(ways, c.Stages())
	}
	want := []string{
		"relay > tls:whole > direct", "relay > tls:decoy > direct", "relay > tls:oob > direct",
		"relay > tls:split > direct", "relay > tls:disorder > direct", "relay > tls:records > direct", "relay > tls:pieces > direct", "relay > tls:sni > direct",
		"relay > noise-kcp > dns > dns",
		"relay > reality:whole > direct", "relay > reality:pieces > direct", "relay > reality:sni > direct",
		"relay > cdn:whole > direct", "relay > cdn:decoy > direct", "relay > cdn:oob > direct",
		"relay > cdn:split > direct", "relay > cdn:disorder > direct", "relay > cdn:records > direct", "relay > cdn:pieces > direct", "relay > cdn:sni > direct",
		"relay > quic > direct", "relay > quic:own > direct",
	}
	if strings.Join(ways, ", ") != strings.Join(want, ", ") {
		t.Fatalf("the ways of the link: %q", ways)
	}

	cdn := func(c config.Chain) config.Chain {
		return withOptions(t, c, func(o map[string]any) {
			if o["server"] != "cdn.novra.test:443" || o["host"] != "cdn.novra.test" || o["path"] != "/a-secret-path" {
				t.Errorf("the CDN's chain: %v", o)
			}
			o["server"] = strings.TrimPrefix(edge.URL, "https://")
			o["ca"] = string(caPEM)
		})
	}
	way := func(name string) config.Chain { return p.Chains[slices.Index(ways, "relay > "+name+" > direct")] }
	chains := map[string]config.Chain{
		"reality":                              way("reality:whole"),
		"reality in tiny pieces over the name": way("reality:sni"),
		"cdn":                                  cdn(way("cdn:whole")),
		"cdn behind another name":              cdn(way("cdn:decoy")),
		"cdn with an urgent byte":              cdn(way("cdn:oob")),
		"cdn, cut after its first bytes":       cdn(way("cdn:split")),
		"cdn, its second half first":           cdn(way("cdn:disorder")),
		"cdn in two records":                   cdn(way("cdn:records")),
		"cdn in pieces":                        cdn(way("cdn:pieces")),
		"quic hopping every second": withOptions(t, way("quic"), func(o map[string]any) {
			if o["ports"] != fmt.Sprintf("%d-%d", quicBase+1, quicBase+3) || o["name"] != "quic.novra.test" || o["pins"] == nil {
				t.Errorf("the QUIC chain: %v", o)
			}
			o["hop_every"] = 1
		}),
	}
	for name, c := range chains {
		t.Run(name, func(t *testing.T) {
			ch, err := build(t, c, 20*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer ch.Close()
			for range 2 {
				got, err := fetch(t, ch, dest.URL)
				if err != nil || !bytes.Equal(got, body) {
					t.Fatalf("fetched %d bytes, %v", len(got), err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if a, err := ch.Stages()[0].(accounter).Account(ctx); err != nil || a.Name != "alice" {
				t.Errorf("alice's account: %+v, %v", a, err)
			}
		})
	}

	// Whoever is not a client meets the real site, its certificate and
	// its page; so does one who asks for another name.
	for _, name := range []string{"www.target.test", "elsewhere.test"} {
		conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", realityPort), &tls.Config{ServerName: name, InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := conn.ConnectionState().PeerCertificates[0].Subject.CommonName; got != "www.target.test" {
			t.Errorf("%s: the certificate of %q", name, got)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", name)
		page, _ := io.ReadAll(conn)
		conn.Close()
		if !strings.Contains(string(page), "the real site") {
			t.Errorf("%s: %q", name, page)
		}
	}
	// Bytes that are no TLS go to the site too, and come back as it
	// answers them.
	if conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", realityPort)); err == nil {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		answer, _ := io.ReadAll(conn)
		conn.Close()
		if !strings.Contains(string(answer), "400") {
			t.Errorf("plain HTTP to the reality port: %q", answer)
		}
	}
	// A client with another server's key is not let in: its hello is
	// handed to the site, whose certificate it does not take.
	other, _, _ := noise.GenerateKey()
	otherPub, _ := noise.PublicKey(other)
	wrong := withOptions(t, way("reality:whole"), func(o map[string]any) { o["server_key"] = noise.FormatKey(otherPub) })
	if ch, err := build(t, wrong, 10*time.Second); err == nil || !strings.Contains(err.Error(), "did not answer as the link's server") {
		if ch != nil {
			ch.Close()
		}
		t.Errorf("with another server's key: %v", err)
	}

	// The CDN's other paths get the server's page.
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", cdnPort))
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(page), "<h1>Welcome</h1>") {
		t.Errorf("the CDN inbound's page: %d %q", resp.StatusCode, page)
	}
}

// QUIC with its packets scrambled carries the session, and is not taken by
// a server without the password.
func TestQUICScrambled(t *testing.T) {
	base := freeUDPRange(t, 1)
	ts := startServer(t, func(f *File) {
		f.Inbounds = []Inbound{{Type: InboundQUIC, Listen: fmt.Sprintf("127.0.0.1:%d", base), Address: fmt.Sprintf("127.0.0.1:%d", base), Obfs: "a password"}}
	})
	dest, body := payloadServer(t, 256<<10)
	link, _ := ts.UserLink("alice")
	p, _ := config.DecodeLink(link)
	ch, err := build(t, p.Chains[0], 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fetch(t, ch, dest.URL)
	ch.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("fetched %d bytes, %v", len(got), err)
	}
	wrong := withOptions(t, p.Chains[0], func(o map[string]any) { o["obfs"] = "another" })
	if ch, err := build(t, wrong, 5*time.Second); err == nil {
		ch.Close()
		t.Error("connected with another password")
	}
	plain := withOptions(t, p.Chains[0], func(o map[string]any) { delete(o, "obfs") })
	if ch, err := build(t, plain, 5*time.Second); err == nil {
		ch.Close()
		t.Error("connected without scrambling")
	}
}

// What the file says of the new ways is checked.
func TestWaysInTheFile(t *testing.T) {
	alice, _ := NewUser("alice")
	ok := func(in Inbound) error {
		return (&File{Inbounds: []Inbound{in}, Users: []User{alice}}).Validate()
	}
	for name, c := range map[string]struct {
		in   Inbound
		want string
	}{
		"reality":              {Inbound{Type: InboundReality, Address: "203.0.113.7", Target: "www.example.com:443"}, ""},
		"reality, no target":   {Inbound{Type: InboundReality, Address: "203.0.113.7"}, "target"},
		"reality, no address":  {Inbound{Type: InboundReality, Target: "www.example.com:443"}, "address"},
		"reality, IP target":   {Inbound{Type: InboundReality, Address: "203.0.113.7", Target: "192.0.2.1:443"}, "server_names"},
		"reality, go":          {Inbound{Type: InboundReality, Address: "203.0.113.7", Target: "a.example:443", Fingerprint: "go"}, "browser"},
		"reality, certificate": {Inbound{Type: InboundReality, Address: "203.0.113.7", Target: "a.example:443", Certificate: "self"}, "not for reality"},
		"cdn":                  {Inbound{Type: InboundCDN, Host: "cdn.example.com", Path: "/x"}, ""},
		"cdn, no path":         {Inbound{Type: InboundCDN, Host: "cdn.example.com"}, "path"},
		"cdn, address host":    {Inbound{Type: InboundCDN, Host: "192.0.2.1", Path: "/x"}, "host"},
		"cdn, acme":            {Inbound{Type: InboundCDN, Host: "cdn.example.com", Path: "/x", Certificate: "acme"}, "Let's Encrypt"},
		"quic":                 {Inbound{Type: InboundQUIC, Address: "203.0.113.7", Ports: "20000-20100", Obfs: "x"}, ""},
		"quic, bad ports":      {Inbound{Type: InboundQUIC, Address: "203.0.113.7", Ports: "20100-20000"}, "ports"},
		"quic, too many ports": {Inbound{Type: InboundQUIC, Address: "203.0.113.7", Ports: "20000-30000"}, "more than"},
		"tls with a target":    {Inbound{Type: InboundTLS, Name: "a.example", Target: "x:443"}, "for reality"},
		"dns with ports":       {Inbound{Type: InboundDNS, Zone: "t.example.com", Ports: "1-2"}, "for QUIC"},
	} {
		err := ok(c.in)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// QUIC and TLS may share a port's number; QUIC's ports may not meet
	// another's.
	both := &File{Users: []User{alice}, Inbounds: []Inbound{
		{Type: InboundTLS, Name: "a.example"},
		{Type: InboundQUIC, Name: "a.example", Ports: "20000-20010"},
		{Type: InboundDNS, Zone: "t.example.com", Listen: ":20005"},
	}}
	if err := both.Validate(); err == nil || !strings.Contains(err.Error(), "udp :20005") {
		t.Errorf("a DNS port inside QUIC's: %v", err)
	}
	both.Inbounds = both.Inbounds[:2]
	if err := both.Validate(); err != nil {
		t.Errorf("TLS and QUIC on 443: %v", err)
	}
}

// A way over QUIC in each of its forms: nothing first, a STUN request or a
// DNS query first, as its link gives them; scrambled and not, over one
// port and hopping over several; and the forms it may have.
func TestQUICFirstPackets(t *testing.T) {
	for _, hop := range []bool{false, true} {
		for _, obfs := range []string{"", "a password"} {
			t.Run(fmt.Sprintf("hop %v, obfs %q", hop, obfs), func(t *testing.T) {
				base := freeUDPRange(t, 4)
				ts := startServer(t, func(f *File) {
					in := Inbound{Type: InboundQUIC, Listen: fmt.Sprintf("127.0.0.1:%d", base), Address: fmt.Sprintf("127.0.0.1:%d", base), Obfs: obfs,
						Forms: []string{config.FormWhole, config.FormSTUN, config.FormDNS}}
					if hop {
						in.Ports = fmt.Sprintf("%d-%d", base+1, base+3)
					}
					f.Inbounds = []Inbound{in}
				})
				dest, body := payloadServer(t, 64<<10)
				link, _ := ts.UserLink("alice")
				p, _ := config.DecodeLink(link)
				if len(p.Chains) != 4 || p.Chains[3].Session.Form() != config.FormOwn {
					t.Fatalf("%d chains, the last %s", len(p.Chains), p.Chains[len(p.Chains)-1].Stages())
				}
				for i, want := range []string{"", config.FormSTUN, config.FormDNS} {
					if got := p.Chains[i].Session.Form(); got != want {
						t.Errorf("chain %d: form %q", i, got)
					}
					ch, err := build(t, p.Chains[i], 20*time.Second)
					if err != nil {
						t.Fatalf("%q: %v", want, err)
					}
					got, err := fetch(t, ch, dest.URL)
					ch.Close()
					if err != nil || !bytes.Equal(got, body) {
						t.Fatalf("%q: fetched %d bytes, %v", want, len(got), err)
					}
				}
			})
		}
	}
	alice, _ := NewUser("alice")
	for forms, ok := range map[string]bool{"whole stun dns": true, "stun": true, "pieces": false, "sni": false, "own": false, "stun stun": false} {
		in := Inbound{Type: InboundQUIC, Address: "203.0.113.7", Forms: strings.Fields(forms)}
		if err := (&File{Inbounds: []Inbound{in}, Users: []User{alice}}).Validate(); (err == nil) != ok {
			t.Errorf("forms %q: %v", forms, err)
		}
	}
	if err := (&File{Inbounds: []Inbound{{Type: InboundSSH, Address: "203.0.113.7", Forms: []string{"stun"}}}, Users: []User{alice}}).Validate(); err == nil {
		t.Error("forms on SSH were taken")
	}
}

// Connecting is timed by its steps: the connection, the handshake.
func TestConnectingIsTimedByStep(t *testing.T) {
	ts := startServer(t, nil)
	link, _ := ts.UserLink("alice")
	p, _ := config.DecodeLink(link)
	steps := phase.New()
	ctx, cancel := context.WithTimeout(phase.With(context.Background(), steps), 20*time.Second)
	defer cancel()
	ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, p.Chains[0])
	if err != nil {
		t.Fatal(err)
	}
	ch.Close()
	got := steps.Milliseconds()
	if got[phase.Connect] == 0 || got[phase.Handshake] == 0 || got[phase.Connect] > got[phase.Handshake] {
		t.Errorf("steps of the TLS way: %v", got)
	}
	if _, ok := got[phase.Name]; ok {
		t.Errorf("an address was looked up: %v", got)
	}
}
