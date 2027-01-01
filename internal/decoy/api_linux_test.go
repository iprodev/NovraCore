// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/iprodev/novracore/internal/control"
	"github.com/iprodev/novracore/internal/testpeer"
)

// The program itself has a device of WARP's registered on a network that stops each connection
// which shows the registration API's name, whole or in pieces, whether it says so or not. And
// where nothing is stopped it is registered as soon as ever, in pieces.
func TestADeviceIsRegisteredWhereTheNameIsStopped(t *testing.T) {
	const name = "hidden.example.test"
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	programs := t.TempDir()
	novra := os.Getenv("NOVRA_PROGRAM") // another version's, to compare with
	if novra == "" {
		novra = filepath.Join(programs, "novra")
		if out, err := exec.Command("go", "build", "-o", novra, "github.com/iprodev/novracore/cmd/novra").CombinedOutput(); err != nil {
			t.Fatalf("building the program: %v\n%s", err, out)
		}
	}
	cert, _ := certificate(t, name)
	ca := filepath.Join(programs, "ca.pem")
	must(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600))
	api := testpeer.StartWARP(t)
	behind, err := url.Parse(api.API)
	must(t, err)

	for _, tc := range []struct {
		what   string
		filter *stopping
		form   string
		within time.Duration
	}{
		{"nothing is stopped", nil, "pieces", 2 * time.Second},
		{"each is cut off", &stopping{}, "decoy|oob", 4 * time.Second},
		{"nothing is said", &stopping{mute: true}, "decoy|oob", 10 * time.Second},
	} {
		t.Run(tc.what, func(t *testing.T) {
			r := newRoad(t, 12, 5)
			var at net.Listener
			r.far.in(t, func() { at, err = net.Listen("tcp4", farIP+":443") })
			must(t, err)
			if f := tc.filter; f != nil {
				if f.name, f.conns, f.shown = name, map[netip.AddrPort]*beginning{}, map[string]int{}; !f.mute {
					f.over = r.over
				}
				r.watch(f.pass, nil)
			}
			quiet := log.New(io.Discard, "", 0)
			cdn := &http.Server{ErrorLog: quiet, Handler: &httputil.ReverseProxy{ErrorLog: quiet, Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(behind) }},
				TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
			go cdn.ServeTLS(at, "", "")
			defer cdn.Close()

			r.near.in(t, func() {
				var lo netlink.Link
				if lo, err = netlink.LinkByName("lo"); err == nil {
					err = netlink.LinkSetUp(lo)
				}
			})
			must(t, err)
			dir := t.TempDir()
			store, socket := filepath.Join(dir, "store"), filepath.Join(dir, "novra.sock")
			if out, err := exec.Command(novra, "settings", "set", "-dir", store, "warp.api", name+"@"+farIP).CombinedOutput(); err != nil {
				t.Fatalf("novra settings set: %v\n%s", err, out)
			}
			says := &said{}
			serves := exec.Command(novra, "service", "-dir", store, "-socket", socket, "-v")
			serves.Stdout, serves.Stderr, serves.Env = says, says, append(os.Environ(), "SSL_CERT_FILE="+ca)
			r.near.in(t, func() { err = serves.Start() })
			must(t, err)
			defer func() {
				serves.Process.Kill()
				serves.Wait()
				if t.Failed() {
					t.Log(says)
				}
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			var asks *control.Client
			for end := time.Now().Add(20 * time.Second); asks == nil; time.Sleep(20 * time.Millisecond) {
				if asks, err = control.Dial(ctx, socket); err != nil && time.Now().After(end) {
					t.Fatal(err)
				}
			}
			defer asks.Close()

			for _, time_ := range []string{"the first time", "the second"} {
				began := time.Now()
				var made control.ImportResult
				if err := asks.Call(ctx, control.MethodWARPRegister, control.WARPParams{}, &made); err != nil {
					t.Fatalf("%s: none was registered in %v: %v", time_, time.Since(began).Round(time.Millisecond), err)
				}
				took := time.Since(began)
				if took > tc.within {
					t.Errorf("%s: it took %v", time_, took)
				}
				t.Logf("%s: registered after %v", time_, took.Round(time.Millisecond))
			}
			if in := regexp.MustCompile(`registration API was reached".* form=(\w+)`).FindAllStringSubmatch(says.String(), -1); len(in) != 1 || !slices.Contains(strings.Split(tc.form, "|"), in[0][1]) {
				t.Errorf("the API was reached in %q, not %q", in, tc.form)
			} else {
				t.Logf("the form was %s", in[0][1])
			}
			if n := strings.Count(strings.Join(api.Requests(), " "), "register"); n == 0 {
				t.Error("the API was asked for nothing")
			}
			if tc.filter != nil && tc.filter.read()[name] == 0 {
				t.Error("nothing was stopped: this is not the network it is to be")
			}
		})
	}
}
