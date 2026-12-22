// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	"github.com/iprodev/novracore/internal/carrier"
)

// Encrypted names with Cloudflare itself, for each name in NOVRA_ECH_HOSTS
// (space between): its record gives a configuration, and what Cloudflare
// says of the connection (/cdn-cgi/trace) is that the name came encrypted,
// over TCP as each browser and over HTTP/3; and so with an old
// configuration, after the new one it is given.
func TestLiveECH(t *testing.T) {
	hosts := strings.Fields(os.Getenv("NOVRA_ECH_HOSTS"))
	if len(hosts) == 0 {
		t.Skip("NOVRA_ECH_HOSTS names no host")
	}
	for _, host := range hosts {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		list, err := lookupECH(ctx, host)
		if err != nil || list == nil {
			t.Fatalf("%s: its ECH configuration: %d bytes, %v", host, len(list), err)
		}
		t.Logf("%s: %d bytes of configuration, %s seen in its place", host, len(list), carrier.ECHPublicName(list))
		req := func() *http.Request {
			r, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/cdn-cgi/trace", nil)
			return r
		}
		check := func(what, want string, resp *http.Response, err error) {
			t.Helper()
			if err != nil {
				t.Errorf("%s, %s: %v", host, what, err)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			trace := string(body)
			t.Logf("%s, %s: %s %s", host, what, line(trace, "sni"), line(trace, "http"))
			if line(trace, "sni") != "sni=encrypted" || line(trace, "http") != want {
				t.Errorf("%s, %s: %s, %s", host, what, line(trace, "sni"), line(trace, "http"))
			}
		}
		old := bytes.Clone(list)
		if name := carrier.ECHPublicName(list); name != "" {
			// The same key by another number: a key it does not have.
			old[2+4]++
		}
		for _, f := range []carrier.Fingerprint{carrier.FingerprintChrome, carrier.FingerprintFirefox, carrier.FingerprintGo} {
			for what, config := range map[string][]byte{"": list, ", old configuration": old} {
				o := carrier.Options{Fingerprint: f, ECH: map[string][]byte{host: config}}
				conn, proto, err := o.DialTLS(ctx, host, []string{"h2"}, func(ctx context.Context) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "tcp", host+":443")
				})
				if err != nil || proto != "h2" {
					t.Errorf("%s, %s%s: %q, %v", host, f, what, proto, err)
					continue
				}
				cc, err := (&http2.Transport{}).NewClientConn(conn)
				if err != nil {
					t.Error(err)
					continue
				}
				resp, err := cc.RoundTrip(req())
				check(string(f)+what, "http=http/2", resp, err)
				cc.Close()
			}
		}
		h3 := &http3.Transport{TLSClientConfig: &tls.Config{ServerName: host, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: list}, QUICConfig: &quic.Config{}}
		resp, err := h3.RoundTrip(req())
		check("HTTP/3", "http=http/3", resp, err)
		h3.Close()
	}
}

func line(trace, key string) string {
	for l := range strings.Lines(trace) {
		if strings.HasPrefix(l, key+"=") {
			return strings.TrimSpace(l)
		}
	}
	return ""
}

var quickTunnel = regexp.MustCompile(`https://([a-z0-9-]+\.trycloudflare\.com)`)

// A way itself through Cloudflare, with the name encrypted: a server here,
// its CDN way behind a quick tunnel of cloudflared's (NOVRA_CLOUDFLARED,
// the program), and what it carries. Not XHTTP: a quick tunnel holds back
// answers that come as events, and its names have no HTTP/3.
func TestLiveWaysThroughCloudflare(t *testing.T) {
	program := os.Getenv("NOVRA_CLOUDFLARED")
	if program == "" {
		t.Skip("NOVRA_CLOUDFLARED names no program")
	}
	tunnel := func(port int) string {
		t.Helper()
		cmd := exec.Command(program, "tunnel", "--no-autoupdate", "--url", fmt.Sprintf("http://127.0.0.1:%d", port))
		out, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		found := make(chan string, 1)
		up := make(chan struct{}, 8)
		go func() {
			for s := bufio.NewScanner(out); s.Scan(); {
				if m := quickTunnel.FindStringSubmatch(s.Text()); m != nil {
					select {
					case found <- m[1]:
					default:
					}
				}
				if strings.Contains(s.Text(), "Registered tunnel connection") {
					select {
					case up <- struct{}{}:
					default:
					}
				}
			}
		}()
		var host string
		select {
		case host = <-found:
		case <-time.After(time.Minute):
			t.Fatal("cloudflared gave no name")
		}
		select {
		case <-up:
		case <-time.After(time.Minute):
			t.Fatal("cloudflared did not connect")
		}
		return host
	}
	port := freePort(t, false)
	host := tunnel(port)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", port), Host: host, Path: "/a-secret-path"})
	})
	time.Sleep(10 * time.Second) // the name spreads
	// Quick tunnels' names have no ECH in their records; Cloudflare's keys
	// are the same for all it serves, and it takes theirs encrypted too.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	list, err := lookupECH(ctx, "crypto.cloudflare.com")
	if err != nil || list == nil {
		t.Fatalf("Cloudflare's ECH configuration: %d bytes, %v", len(list), err)
	}
	ts.ech.note(host, list, nil)
	_, by := waysOf(t, ts)
	dest, body := payloadServer(t, 1<<20)
	for _, way := range []string{"cdn:whole", "cdn:ech"} {
		t.Run(way, func(t *testing.T) {
			c, ok := by[way]
			if !ok {
				t.Fatal("not in the link")
			}
			start := time.Now()
			ch, err := build(t, c, 40*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer ch.Close()
			made := time.Since(start)
			got, err := fetch(t, ch, dest.URL)
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("fetched %d bytes, %v", len(got), err)
			}
			t.Logf("up in %v, 1 MiB in %v more", made.Round(time.Millisecond), (time.Since(start) - made).Round(time.Millisecond))
		})
	}
}
