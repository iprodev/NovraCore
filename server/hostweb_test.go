// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"net"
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
