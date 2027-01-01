// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/engine"
	quic "github.com/iprodev/novracore/internal/quicgo"
	"github.com/iprodev/novracore/internal/quicgo/http3"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
)

// hidden is what the live tests may print of a real server, as the logs of
// a public repository are read by anyone: each of names by its number, and
// no address.
func hidden(names []string) func(format string, args ...any) string {
	var of []string
	for i, n := range names {
		of = append(of, n, fmt.Sprintf("name %d", i+1))
	}
	named := strings.NewReplacer(of...)
	return func(format string, args ...any) string {
		return anyAddress.ReplaceAllString(named.Replace(strings.ToLower(fmt.Sprintf(format, args...))), "(address)")
	}
}

var anyAddress = regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}\b|\[?\b[0-9a-f]{1,4}(:[0-9a-f]{0,4}){2,7}\b\]?`)

func TestHidden(t *testing.T) {
	say := hidden([]string{"cdn.a.test", "b.test"})
	for in, want := range map[string]string{
		"lookup CDN.a.test on 192.0.2.7:53: no such host": "lookup name 1 on (address):53: no such host",
		"dial tcp [2001:db8::7]:443: b.test refused":      "dial tcp (address):443: name 2 refused",
		"up in 1.2s, 5 mb in 3s":                          "up in 1.2s, 5 mb in 3s",
	} {
		if got := say("%s", in); got != want {
			t.Errorf("%q is said as %q, want %q", in, got, want)
		}
	}
}

// Encrypted names with Cloudflare itself, for each name in NOVRA_ECH_HOSTS
// (space between): its record gives a configuration, and what Cloudflare
// says of the connection (/cdn-cgi/trace) is that the name came encrypted,
// over TCP as each browser and over HTTP/3, with STUN ahead of it too; and so
// with an old configuration, after the new one it is given.
func TestLiveECH(t *testing.T) {
	hosts := strings.Fields(os.Getenv("NOVRA_ECH_HOSTS"))
	if len(hosts) == 0 {
		t.Skip("NOVRA_ECH_HOSTS names no host")
	}
	say := hidden(hosts)
	for _, host := range hosts {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		list, err := lookupECH(ctx, host)
		if err != nil || list == nil {
			t.Fatal(say("%s: its ECH configuration: %d bytes, %v", host, len(list), err))
		}
		t.Log(say("%s: %d bytes of configuration, %s seen in its place", host, len(list), carrier.ECHPublicName(list)))
		req := func() *http.Request {
			r, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/cdn-cgi/trace", nil)
			return r
		}
		check := func(what, want string, resp *http.Response, err error) {
			t.Helper()
			if err != nil {
				t.Error(say("%s, %s: %v", host, what, err))
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			trace := string(body)
			t.Log(say("%s, %s: %s %s", host, what, line(trace, "sni"), line(trace, "http")))
			if line(trace, "sni") != "sni=encrypted" || line(trace, "http") != want {
				t.Error(say("%s, %s: %s, %s", host, what, line(trace, "sni"), line(trace, "http")))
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
					t.Error(say("%s, %s%s: %q, %v", host, f, what, proto, err))
					continue
				}
				cc, err := (&http2.Transport{}).NewClientConn(conn)
				if err != nil {
					t.Error(say("%s, %s%s: %v", host, f, what, err))
					continue
				}
				resp, err := cc.RoundTrip(req())
				check(string(f)+what, "http=http/2", resp, err)
				cc.Close()
			}
		}
		for what, first := range map[string]string{"HTTP/3": "", "HTTP/3, begun as a call": udpway.FirstSTUN} {
			pc, err := net.ListenPacket("udp", ":0")
			if err != nil {
				t.Fatal(err)
			}
			h3 := &http3.Transport{
				TLSClientConfig: &tls.Config{ServerName: host, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: list},
				QUICConfig:      &quic.Config{},
				Dial: func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
					to, err := net.ResolveUDPAddr("udp", addr)
					if err != nil {
						return nil, err
					}
					return (&quic.Transport{Conn: udpway.Greeting(pc, first)}).DialEarly(ctx, to, tc, qc)
				},
			}
			resp, err := h3.RoundTrip(req())
			check(what, "http=http/3", resp, err)
			h3.Close()
			pc.Close()
		}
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

// The ways of a real server through Cloudflare, of the link in NOVRA_LINK:
// each comes up and carries 5 MB down and 1 MB up, with its name encrypted
// and without, behind another and with an urgent byte in it, and over HTTP/3
// with STUN ahead, with a DNS query, and without. A form that is not in the link, as the server is
// older or its owner chose others, is tried all the same: with the name
// encrypted by the configuration of its DNS record.
func TestLiveLink(t *testing.T) {
	link := strings.TrimSpace(os.Getenv("NOVRA_LINK"))
	if link == "" {
		t.Skip("NOVRA_LINK holds no link")
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal("NOVRA_LINK holds no link that can be read") // the error may quote it
	}
	from := givesAndTakes(t)
	type options struct {
		Server string            `json:"server"`
		Host   string            `json:"host"`
		Path   string            `json:"path"`
		HTTP3  bool              `json:"http3"`
		ECH    map[string]string `json:"ech"`
	}
	read := func(c config.Chain) (o options, throughCDN bool) {
		if c.Session == nil || c.Session.Type != "cdn" && c.Session.Type != "xhttp" {
			return o, false
		}
		json.Unmarshal(c.Session.Options, &o)
		return o, o.Host != ""
	}
	way := func(c config.Chain, o options) string { return fmt.Sprint(c.Session.Type, o.Host, o.HTTP3) }
	encrypted := map[string]bool{}
	for _, c := range p.Chains {
		if o, ok := read(c); ok && len(o.ECH) > 0 {
			encrypted[way(c, o)] = true
		}
	}
	chains := p.Chains
	for _, c := range p.Chains {
		o, ok := read(c)
		if !ok || encrypted[way(c, o)] {
			continue
		}
		encrypted[way(c, o)] = true
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		list, err := lookupECH(ctx, o.Host)
		cancel()
		if err != nil || list == nil {
			t.Errorf("no ECH configuration was found for the name of a %s way", c.Session.Type)
			continue
		}
		chains = append(chains, withOptions(t, c, func(so map[string]any) {
			so["ech"], so["fragment"] = map[string]string{o.Host: base64.StdEncoding.EncodeToString(list)}, false
		}))
	}
	if len(encrypted) == 0 {
		t.Error("the link has no way through a CDN")
	}
	given := map[string]bool{}
	for _, c := range p.Chains {
		if o, ok := read(c); ok {
			given[way(c, o)+c.Session.Form()] = true
		}
	}
	for _, c := range p.Chains {
		o, ok := read(c)
		if !ok {
			continue
		}
		with := map[string]map[string]any{}
		switch c.Session.Form() {
		case config.FormWhole:
			for _, form := range []string{config.FormDecoy, config.FormOOB, config.FormSplit, config.FormDisorder, config.FormRecords} {
				with[form] = map[string]any{"hello": map[string]any{"as": form}}
			}
		case config.FormH3:
			with[config.FormH3STUN] = map[string]any{"first": config.FormSTUN}
			with[config.FormH3DNS] = map[string]any{"first": config.FormDNS}
			with[config.FormH3Own] = map[string]any{"first": config.FormOwn}
		}
		for form, more := range with {
			if !given[way(c, o)+form] {
				chains = append(chains, withOptions(t, c, func(so map[string]any) {
					delete(so, "fragment")
					for k, v := range more {
						so[k] = v
					}
				}))
			}
		}
	}
	for _, c := range chains {
		o, ok := read(c)
		if !ok {
			continue
		}
		form := c.Session.Form()
		names := []string{strings.ToLower(o.Host)}
		if at, _, err := net.SplitHostPort(o.Server); err == nil && !strings.EqualFold(at, o.Host) {
			names = append(names, strings.ToLower(at))
		}
		if o.Path != "" && o.Path != "/" {
			names = append(names, strings.ToLower(o.Path))
		}
		say := hidden(names)
		carries := func(t *testing.T, env transport.Env) {
			start := time.Now()
			log, saidOf := decoysSaid()
			defer func() {
				for _, line := range saidOf() {
					t.Log(say("%s", line))
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			env.Logger = log
			ch, err := chain.Build(ctx, builtin.Registry(), env, c)
			if err != nil {
				t.Fatal(say("not up: %v", err))
			}
			defer ch.Close()
			took := func() time.Duration {
				d := time.Since(start).Round(time.Millisecond)
				start = time.Now()
				return d
			}
			made := took()
			got, err := fetch(t, ch, from)
			if err != nil || len(got) < 5_000_000 {
				t.Fatal(say("up in %v, then %d bytes down: %v", made, len(got), err))
			}
			came := took()
			resp, err := clientOver(t, ch).Post(from, "application/octet-stream", bytes.NewReader(make([]byte, 1_000_000)))
			if err != nil {
				t.Fatal(say("up in %v, 5 MB down in %v, then 1 MB up: %v", made, came, err))
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatal(say("up in %v, 5 MB down in %v, then 1 MB up: %s", made, came, resp.Status))
			}
			t.Log(say("up in %v, 5 MB down in %v, 1 MB up in %v", made, came, took()))
			if form == config.FormDecoy && !wentAhead(saidOf(), env.CDN != nil) {
				t.Error("no decoy went, and what is said of it here has why")
			}
		}
		if !c.BeginsWithOwn() {
			t.Run(c.Session.Type+" "+form, func(t *testing.T) { carries(t, transport.Env{}) })
			if form == config.FormDecoy {
				t.Run(c.Session.Type+" "+form+" inside the message", func(t *testing.T) { carries(t, transport.Env{CDN: insideTheMessage()}) })
			}
			continue
		}
		// Packets as an owner writes them for a network: those of others' guides, and as many as
		// there may be.
		for _, b := range []firsts.Beginning{
			{Name: "as Xray", Packets: []string{"<b 0d0a0d0a><t><r 24>"}},
			{Name: "as AmneziaWG", Packets: []string{"<r 2><b 0x8580000100010000000004796162730679616e6465780272750000010001c00c000100010000026d000457fa27d1>"}},
			{Name: "three packets", Packets: []string{"<c><rc 5-20><rd 3>", "<n><r 1000-1200>", "<r 1250>"}},
		} {
			t.Run(c.Session.Type+" "+form+", "+b.Name, func(t *testing.T) {
				made := false
				carries(t, transport.Env{Firsts: func() transport.Firsts {
					return transport.Firsts{List: firsts.Read([]firsts.Beginning{b}), Fared: func(_ string, how transport.FirstFared, _ transport.Address) {
						made = made || how == transport.FirstMade
					}}
				}})
				if !made {
					t.Error("it is not said that the connection was made behind them")
				}
			})
		}
	}
}

// A way over HTTP/3 of a real server through Cloudflare (NOVRA_LINK) goes on over
// another port of this end's, again and again, with all that is under way on it: no
// connection is made anew, and 5 MB come down and 1 MB goes up.
func TestLiveH3OverAnotherPort(t *testing.T) {
	link := strings.TrimSpace(os.Getenv("NOVRA_LINK"))
	if link == "" {
		t.Skip("NOVRA_LINK holds no link")
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal("NOVRA_LINK holds no link that can be read") // the error may quote it
	}
	from, tried := givesAndTakes(t), false
	for _, c := range p.Chains {
		if c.Session == nil || c.Session.Type != "xhttp" {
			continue
		}
		var o struct {
			Server string `json:"server"`
			Host   string `json:"host"`
			Path   string `json:"path"`
			HTTP3  bool   `json:"http3"`
		}
		json.Unmarshal(c.Session.Options, &o)
		if !o.HTTP3 || o.Host == "" {
			continue
		}
		tried = true
		say := hidden([]string{strings.ToLower(o.Host), strings.ToLower(o.Path)})
		for _, every := range []struct {
			packets int
			lived   time.Duration
			lasts   time.Duration
		}{{0, 0, 10 * time.Second}, {0, 3 * time.Second, 40 * time.Second}, {0, 1500 * time.Millisecond, 40 * time.Second}, {0, 750 * time.Millisecond, 30 * time.Second},
			{0, 350 * time.Millisecond, 30 * time.Second}, {250, 30 * time.Second, 20 * time.Second}} {
			t.Run(fmt.Sprintf("%s, %d packets, %v", c.Session.Form(), every.packets, every.lived), func(t *testing.T) {
				var limits *udpway.Limits
				if every.lived > 0 {
					limits = udpway.NewLimits(udpway.Learned{After: every.packets, Within: every.lived, Known: 2,
						Stops: []udpway.Stop{{At: time.Now(), Packets: max(3*every.packets, 401), Lived: 2 * every.lived, Call: true}}}, nil, nil)
				}
				var lost atomic.Int32
				start := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				defer cancel()
				ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{H3Limits: func() *udpway.Limits { return limits }, Ways: func(n transport.WayNews) {
					if n.Lost {
						lost.Add(1)
						t.Log(say("a way was lost after %v: %v", n.Lived, n.Err))
					}
				}}, c)
				if err != nil {
					t.Fatal(say("not up: %v", err))
				}
				defer ch.Close()
				made := time.Since(start)
				client := clientOver(t, ch)
				client.Timeout = 10 * time.Second
				// Something small is asked for again and again, and beside it something big.
				var big sync.WaitGroup
				big.Go(func() {
					for range 4 {
						began := time.Now()
						got, err := fetch(t, ch, from)
						t.Log(say("%d bytes down in %v: %v", len(got), time.Since(began).Round(time.Millisecond), err))
						time.Sleep(every.lasts / 5)
					}
				})
				var took []time.Duration
				failed := 0
				for end := time.Now().Add(every.lasts); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
					began := time.Now()
					resp, err := client.Get("https://www.cloudflare.com/cdn-cgi/trace")
					if err != nil {
						failed++
						t.Log(say("asked, and %v", err))
						continue
					}
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					took = append(took, time.Since(began))
				}
				big.Wait()
				slices.Sort(took)
				moves := 0
				for _, st := range ch.Stages() {
					if h, ok := st.(transport.Hearing); ok {
						if own, ok := h.Own(); ok && own.Count.Ports != nil {
							moves = own.Count.Ports.Moves
						}
					}
				}
				t.Logf("up in %v; %d ports left by the last connection, %d connections lost; asked %d times, %d failed, answered in %v mostly, %v at the most", made.Round(time.Millisecond), moves, lost.Load(),
					len(took)+failed, failed, took[len(took)/2].Round(time.Millisecond), took[len(took)-1].Round(time.Millisecond))
			})
		}
	}
	if !tried {
		t.Error("the link has no way over HTTP/3 through a CDN")
	}
}

// decoysSaid is a log, and what is said in it of decoys, with no name or address
// beside it: that one went, through how many routers, or why none did, as where
// Cloudflare is too near.
func decoysSaid() (*slog.Logger, func() []string) {
	var said lockedBuffer
	log := slog.New(slog.NewTextHandler(&said, &slog.HandlerOptions{Level: slog.LevelDebug, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if !slices.Contains([]string{slog.MessageKey, "routers", "fewer", "inside", "why"}, a.Key) {
			return slog.Attr{}
		}
		return a
	}}))
	return log, func() (lines []string) {
		for line := range strings.Lines(said.String()) {
			if strings.Contains(line, "decoy") {
				lines = append(lines, strings.TrimSpace(line))
			}
		}
		return lines
	}
}

// wentAhead reports whether lines, as decoysSaid has them, say that a decoy went, inside the
// message or before it. Cloudflare is some thirteen routers from GitHub's machines: where none
// does, the program sends none.
func wentAhead(lines []string, inside bool) bool {
	return slices.ContainsFunc(lines, func(line string) bool {
		return strings.Contains(line, "a decoy went ahead") && strings.HasSuffix(line, fmt.Sprint("inside=", inside))
	})
}

// insideTheMessage is how ways go on a network on which the system was seen to send a decoy
// itself again, as an old phone's does.
func insideTheMessage() func() transport.CDNWays {
	known := decoy.NewKnown(decoy.Kept{Copied: time.Now()}, nil, nil)
	first := hellos.Initial()
	return func() transport.CDNWays {
		return transport.CDNWays{Names: first.Names, Split: first.Split, Record: first.Record, Known: known}
	}
}

var quickTunnel = regexp.MustCompile(`https://([a-z0-9-]+\.trycloudflare\.com)`)

// throughQuickTunnel is the name of a quick tunnel that program, cloudflared, makes to
// port here, for as long as the test goes on.
func throughQuickTunnel(t *testing.T, program string, port int) string {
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
	found, up := make(chan string, 1), make(chan struct{}, 8)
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
	untilKnown(t, host)
	return host
}

// untilKnown waits until those who keep host's zone know it. Nobody else is asked: who is
// asked too soon has it that there is no such name, and says so for a minute or more.
func untilKnown(t *testing.T, host string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute) // it took up to 8 on 2026-12-28
	defer cancel()
	_, zone, _ := strings.Cut(host, ".")
	keepers, err := net.DefaultResolver.LookupNS(ctx, zone)
	if err != nil || len(keepers) == 0 {
		t.Fatalf("who keeps %s: %v", zone, err)
	}
	ask := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(strings.TrimSuffix(keepers[0].Host, "."), "53"))
	}}
	for began := time.Now(); ; {
		if ips, err := ask.LookupHost(ctx, host+"."); err == nil && len(ips) > 0 {
			t.Logf("the tunnel's name is known after %v", time.Since(began).Round(time.Second))
			return
		}
		select {
		case <-time.After(3 * time.Second):
		case <-ctx.Done():
			t.Fatal("the tunnel's name is not known to those who keep its zone")
		}
	}
}

// givesAndTakes is an address that gives 5 MB and takes what is sent to it, for what the
// ways of a real server carry: this machine's own, behind a quick tunnel of cloudflared's
// (NOVRA_CLOUDFLARED, the program), or NOVRA_LINK_FROM.
func givesAndTakes(t *testing.T) string {
	t.Helper()
	if at := os.Getenv("NOVRA_LINK_FROM"); at != "" {
		return at
	}
	program := os.Getenv("NOVRA_CLOUDFLARED")
	if program == "" {
		t.Skip("NOVRA_CLOUDFLARED names no program, and NOVRA_LINK_FROM no address")
	}
	payload := make([]byte, 5_000_000)
	rand.Read(payload)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			io.Copy(io.Discard, r.Body)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.Write(payload)
	}))
	t.Cleanup(s.Close)
	return "https://" + throughQuickTunnel(t, program, s.Listener.Addr().(*net.TCPAddr).Port)
}

// A way itself through Cloudflare, with the name encrypted: a server here,
// its CDN way behind a quick tunnel of cloudflared's (NOVRA_CLOUDFLARED,
// the program), and what it carries. Not XHTTP: a quick tunnel holds back
// answers that come as events, and its names have no HTTP/3.
func TestLiveWaysThroughCloudflare(t *testing.T) {
	program := os.Getenv("NOVRA_CLOUDFLARED")
	if program == "" {
		t.Skip("NOVRA_CLOUDFLARED names no program")
	}
	port := freePort(t, false)
	host := throughQuickTunnel(t, program, port)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", port), Host: host, Path: "/a-secret-path"})
	})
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
	const inside = "cdn:decoy inside the message"
	for _, way := range []string{"cdn:whole", "cdn:ech", "cdn:oob", "cdn:decoy", inside, "cdn:split", "cdn:disorder", "cdn:records"} {
		t.Run(way, func(t *testing.T) {
			var env transport.Env
			if way == inside {
				way, env.CDN = "cdn:decoy", insideTheMessage()
			}
			c, ok := by[way]
			if !ok {
				t.Fatal("not in the link")
			}
			start := time.Now()
			log, saidOf := decoysSaid()
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			env.Logger = log
			ch, err := chain.Build(ctx, builtin.Registry(), env, c)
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
			for _, line := range saidOf() {
				t.Log(hidden([]string{host})("%s", line))
			}
			if way == "cdn:decoy" && !wentAhead(saidOf(), env.CDN != nil) {
				t.Error("no decoy went, and what is said of it here has why")
			}
		})
	}
}

// A search for addresses of Cloudflare's as the app makes it, for the way of a server here behind a
// quick tunnel: how many addresses answered, and how many carried the way; and once more where
// every connection that shows the server's name is cut, if NOVRA_STOP is a program that has this
// machine do so with the name it is given.
func TestLiveSearchOfCloudflare(t *testing.T) {
	program := os.Getenv("NOVRA_CLOUDFLARED")
	if program == "" {
		t.Skip("NOVRA_CLOUDFLARED names no program")
	}
	port := freePort(t, false)
	host := throughQuickTunnel(t, program, port)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", port), Host: host, Path: "/a-secret-path",
			Forms: []string{hellos.Whole, hellos.Decoy, hellos.Split}})
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	dest, _ := payloadServer(t, 1<<10)
	for _, stopped := range []bool{false, true} {
		t.Run(map[bool]string{false: "as it is", true: "its name cut"}[stopped], func(t *testing.T) {
			if stopped {
				stop := os.Getenv("NOVRA_STOP")
				if stop == "" {
					t.Skip("NOVRA_STOP names no program")
				}
				if out, err := exec.Command(stop, host).CombinedOutput(); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				if ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, p.Chains[slices.IndexFunc(p.Chains, func(c config.Chain) bool {
					return c.Session != nil && c.Session.Type == "cdn" && c.Session.Form() == hellos.Whole
				})]); err == nil {
					ch.Close()
					t.Fatal("its name is not cut")
				}
			}
			log, saidOf := decoysSaid()
			e := engine.New(engine.Config{Registry: builtin.Registry(), Logger: log})
			for range 2 {
				sub := e.Subscribe()
				began, answered, after := time.Now(), 0, time.Duration(0)
				if err := e.ScanCDN(p, engine.CDNScanOptions{Chain: -1, URL: dest.URL}); err != nil {
					t.Fatal(err)
				}
				var end *engine.CDNScanUpdate
				for end == nil {
					u := (<-sub.C).CDNScan
					switch {
					case u == nil || u.State == "searching":
					case u.State == "checking":
						if answered == 0 {
							answered, after = len(u.Found), time.Since(began)
						}
					default:
						end = u
					}
				}
				sub.Cancel()
				works := 0
				for _, f := range end.Found {
					if f.Works {
						works++
					}
				}
				t.Logf("%s: %d addresses answered, in %.1f s; the way went through %d of the %d it was carried through, in %.1f s in all",
					end.State, answered, after.Seconds(), works, end.Done, time.Since(began).Seconds())
				if works != 8 {
					t.Errorf("%d addresses found, not eight", works)
				}
			}
			for _, line := range slices.Compact(slices.Sorted(slices.Values(saidOf()))) {
				t.Log(hidden([]string{host})("%s", line))
			}
		})
	}
}
