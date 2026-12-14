// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/hostweb/hostwebtest"
	"github.com/iprodev/novracore/internal/transport"
)

// XHTTP ways with a browser's web stack of the host's (Cronet, in the
// app): a plain way, and one over TLS whose certificate an authority
// signed for its address, have their requests made by it, connecting to
// the address in the link; a way that cuts its hello, or whose server is
// pinned, makes its own.
func TestXHTTPThroughTheHostsWebStack(t *testing.T) {
	plainPort, tlsPort := freePort(t, false), freePort(t, false)
	ca, certPEM, keyPEM := anAuthority(t, nil, []net.IP{net.ParseIP("127.0.0.1")}, time.Now().Add(20*time.Hour))
	trusting(t, ca)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", plainPort), Address: "127.0.0.1", Path: "/plain-secret", Plain: true},
			Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Path: "/tls-secret"},
		)
	})
	if _, err := ts.SetWayCertificate(context.Background(), 4, CertRequest{Use: UseFiles, Certificate: certPEM, Key: keyPEM}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	dest, body := payloadServer(t, 1<<20)
	seen := 0
	for _, c := range p.Chains {
		stages := c.Stages()
		if !strings.Contains(stages, "xhttp") {
			continue
		}
		host := hostwebtest.New(roots)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{Web: host.Bridge.For}, c)
		cancel()
		// The whole hello's way and the plain one go by the host;
		// the others cut the hello, which a browser does not, and
		// make their own (here, where the test's authority is not
		// the system's, they fail).
		byHost := stages == "relay > xhttp:plain > direct" || stages == "relay > xhttp:whole > direct"
		if !byHost {
			if ch != nil {
				ch.Close()
			}
			if n := host.Requests(); n > 0 {
				t.Errorf("%s: %d requests by the host", stages, n)
			}
			continue
		}
		seen++
		if err != nil {
			t.Errorf("%s: %v", stages, err)
			continue
		}
		got, err := fetch(t, ch, dest.URL)
		ch.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Errorf("%s: %d bytes, %v", stages, len(got), err)
		}
		if n := host.Requests(); n < 2 {
			t.Errorf("%s: %d requests by the host", stages, n)
		} else {
			want := fmt.Sprintf("GET https://127.0.0.1:%d/tls-secret/", tlsPort)
			if strings.Contains(stages, "plain") {
				want = fmt.Sprintf("GET http://127.0.0.1:%d/plain-secret/", plainPort)
			}
			if !strings.HasPrefix(host.Asked[0], want) || !strings.HasSuffix(host.Asked[0], fmt.Sprintf(" 127.0.0.1:%d", map[bool]int{true: plainPort, false: tlsPort}[strings.Contains(stages, "plain")])) {
				t.Errorf("%s: asked %q", stages, host.Asked[0])
			}
		}
	}
	if seen != 2 {
		t.Errorf("%d ways by the host, want the plain one and the whole one", seen)
	}
}

// XHTTP over HTTP/3: the server listens on the way's port over UDP as
// well, and says so in its answers over TCP, as a site that offers it
// does; links give a chain over HTTP/3, which the engine's own client
// takes over QUIC (pinned or not), and the host's web stack is asked to
// take over HTTP/3.
func TestXHTTPOverHTTP3(t *testing.T) {
	var port int
	for range 50 {
		port = freePort(t, false)
		if PortFree("udp", fmt.Sprintf("127.0.0.1:%d", port)) {
			break
		}
	}
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", port), Address: fmt.Sprintf("127.0.0.1:%d", port), Name: "h3.novra.test", Path: "/h3-secret", HTTP3: true})
	})
	views := ts.Ways()
	if v := views[len(views)-1]; !v.HTTP3 || !slices.Contains(v.Sockets, fmt.Sprintf("udp 127.0.0.1:%d", port)) {
		t.Errorf("the way: %+v", v)
	}
	// Over TCP, the answer says where HTTP/3 is.
	c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true, ServerName: "h3.novra.test"})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: h3.novra.test\r\nConnection: close\r\n\r\n")
	answer, _ := io.ReadAll(c)
	c.Close()
	if !strings.Contains(string(answer), fmt.Sprintf("Alt-Svc: h3=\":%d\"; ma=86400", port)) {
		t.Errorf("no Alt-Svc in the answer over TCP:\n%.400s", answer)
	}

	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var h3 *config.Chain
	for i, c := range p.Chains {
		if c.Stages() == "relay > xhttp:h3 > direct" {
			h3 = &p.Chains[i]
		}
	}
	if h3 == nil {
		t.Fatal("no chain over HTTP/3 in the link")
	}
	withOptions(t, *h3, func(o map[string]any) {
		if o["http3"] != true || o["fragment"] != nil || o["pins"] == nil {
			t.Errorf("the chain over HTTP/3: %v", o)
		}
	})
	dest, body := payloadServer(t, 1<<20)
	ch, err := build(t, *h3, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fetch(t, ch, dest.URL)
	ch.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Errorf("over HTTP/3: %d bytes, %v", len(got), err)
	}

	// The host's stack is asked for HTTP/3; one that takes TCP, as a
	// browser does where UDP does not get through, gets there as well.
	host := hostwebtest.New(nil)
	unpinned := withOptions(t, *h3, func(o map[string]any) { delete(o, "pins") })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ch, err = chain.Build(ctx, builtin.Registry(), transport.Env{Web: host.Bridge.For}, unpinned)
	if err == nil {
		ch.Close()
	}
	if host.Requests() == 0 || !strings.HasSuffix(host.Asked[0], " h3") {
		t.Errorf("the host was asked: %q", host.Asked)
	}
}
