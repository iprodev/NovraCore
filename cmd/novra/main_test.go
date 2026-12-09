// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/server"
)

const profileJSON = `{"schema":1,"id":"cli","name":"CLI test","chains":[
  {"exit":{"type":"relay"},"carrier":{"type":"direct"}}]}`

func execute(stdin string, args ...string) (status int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	status = run(context.Background(), args, strings.NewReader(stdin), &out, &errOut)
	return status, out.String(), errOut.String()
}

func TestLinkEncodeDecode(t *testing.T) {
	status, link, stderr := execute(profileJSON, "link", "encode", "-")
	if status != 0 {
		t.Fatalf("encode status %d, stderr %q", status, stderr)
	}
	link = strings.TrimSpace(link)
	if !strings.HasPrefix(link, "novra://") {
		t.Fatalf("encode printed %q", link)
	}

	status, decoded, stderr := execute("", "link", "decode", link)
	if status != 0 {
		t.Fatalf("decode status %d, stderr %q", status, stderr)
	}
	if !strings.Contains(decoded, `"id": "cli"`) || !strings.Contains(decoded, `"type": "relay"`) {
		t.Errorf("decode printed %s", decoded)
	}
}

func TestStatuses(t *testing.T) {
	tests := []struct {
		args   []string
		stdin  string
		status int
	}{
		{nil, "", 2},
		{[]string{"nope"}, "", 2},
		{[]string{"link"}, "", 2},
		{[]string{"link", "decode"}, "", 2},
		{[]string{"link", "rotate", "x"}, "", 2},
		{[]string{"link", "decode", "novra://???"}, "", 1},
		{[]string{"link", "encode", "-"}, "{", 1},
		{[]string{"version"}, "", 0},
		{[]string{"help"}, "", 0},
		{[]string{"connect"}, "", 2},
		{[]string{"connect", "-listen", "0.0.0.0:1080", "novra://x"}, "", 1},
		{[]string{"connect", "-auth", "nopassword", "novra://x"}, "", 2},
		{[]string{"connect", "-auth", ":secret", "novra://x"}, "", 2},
		// With a password a network address is allowed; the link is what fails.
		{[]string{"connect", "-listen", "0.0.0.0:1080", "-auth", "me:secret", "novra://not-a-link"}, "", 1},
		{[]string{"connect", "novra://not-a-link"}, "", 1},
	}
	for _, tt := range tests {
		if status, _, _ := execute(tt.stdin, tt.args...); status != tt.status {
			t.Errorf("novra %v: status %d, want %d", tt.args, status, tt.status)
		}
	}
}

func TestScanWritesTheBestResolversIntoTheLink(t *testing.T) {
	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		server.Serve(ctx, server.Config{Zone: "t.example.com", PrivateKey: priv}, conn, ln)
		close(done)
	}()
	defer func() { cancel(); <-done }()

	// The tunnel server itself works as a "resolver", over UDP and over
	// TCP; the third one is silent.
	silent, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer silent.Close()
	p, err := server.ClientProfile(server.LinkOptions{Zone: "t.example.com", PublicKey: pub, Resolvers: []string{"8.8.8.8"}})
	if err != nil {
		t.Fatal(err)
	}
	link, _ := config.EncodeLink(p)
	overTCP := "tcp://" + ln.Addr().String()
	list := conn.LocalAddr().String() + "\n" + silent.LocalAddr().String() + "  # silent\n" + overTCP + "\n"

	status, out, stderr := execute(list, "scan", "-link", link, "-top", "3", "-timeout", "2s", "-")
	if status != 0 {
		t.Fatalf("scan: %d %s", status, stderr)
	}
	if !strings.Contains(stderr, "2 of 3 resolvers can carry the tunnel") {
		t.Errorf("stderr: %s", stderr)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	newLink := lines[len(lines)-1]
	got, err := config.DecodeLink(newLink)
	if err != nil {
		t.Fatalf("output link: %v\n%s", err, out)
	}
	if opts := string(got.Chains[0].Carrier.Options); !strings.Contains(opts, `"`+conn.LocalAddr().String()+`"`) ||
		!strings.Contains(opts, `"`+overTCP+`"`) || strings.Contains(opts, "8.8.8.8") {
		t.Errorf("resolvers in the new link: %s", opts)
	}

	if status, _, _ := execute("", "scan", "-zone", "t.example.com", "-top", "1", "-"); status != 2 {
		t.Errorf("-top without -link: status %d, want 2", status)
	}

	// The network's own resolvers, with or without a file; those in both
	// are scanned once.
	defer func(was func() []string) { systemResolvers = was }(systemResolvers)
	systemResolvers = func() []string { return []string{conn.LocalAddr().String(), silent.LocalAddr().String()} }
	status, out, stderr = execute("", "scan", "-link", link, "-lists", "system", "-top", "1", "-timeout", "3s")
	if status != 0 || !strings.Contains(stderr, "1 of 2 resolvers can carry the tunnel") {
		t.Fatalf("scan -lists system: %d %s", status, stderr)
	}
	if got, err := config.DecodeLink(strings.TrimSpace(out[strings.LastIndex(strings.TrimSpace(out), "\n")+1:])); err != nil ||
		!strings.Contains(string(got.Chains[0].Carrier.Options), `["`+conn.LocalAddr().String()+`"]`) {
		t.Errorf("the link after scan -lists system: %v\n%s", err, out)
	}
	if status, _, stderr = execute(list, "scan", "-zone", "t.example.com", "-lists", "system", "-timeout", "3s", "-"); status != 0 || !strings.Contains(stderr, "2 of 3 resolvers can carry the tunnel") {
		t.Errorf("scan -lists system with a file: %d %s", status, stderr)
	}
	if status, _, stderr = execute("", "scan", "-zone", "t.example.com", "-lists", "system,nowhere"); status != 2 || !strings.Contains(stderr, `there is no list "nowhere"`) {
		t.Errorf("scan -lists nowhere: %d %s", status, stderr)
	}
}

func TestSlipsAtTheCommandLineAreNamed(t *testing.T) {
	// A command line that is not understood gets the part of the usage
	// text about its command, and then, last, what is wrong with it: on a
	// phone the last lines are the ones still on the screen.
	for name, c := range map[string]struct {
		args   []string
		about  string // what the usage shown is about
		reason string
	}{
		"a dash that a keyboard changed": {[]string{"warp", "register", "\u2013masque"}, "novra warp register",
			"novra: \"\u2013masque\" begins with a dash that is not the minus sign; keyboards change it. Type -masque"},
		"a word too many":           {[]string{"warp", "register", "masque"}, "novra warp register", `novra: unexpected argument "masque"`},
		"an option misspelt":        {[]string{"warp", "register", "-masqe"}, "novra warp register", "novra: there is no option -masqe"},
		"half a command":            {[]string{"warp"}, "novra warp register", "novra: say register, scan or prefer"},
		"a command that is not one": {[]string{"warp", "status"}, "novra warp scan", `novra: there is no command "warp status"`},
		"no link":                   {[]string{"connect", "-v"}, "novra connect", "novra: the link is missing"},
		"an option after the link":  {[]string{"connect", "novra://x", "-v"}, "novra connect", "novra: -v comes too late: options go right after the command"},
		"no file of resolvers":      {[]string{"scan", "-zone", "t.example.com"}, "novra scan", "novra: the file of resolvers is missing"},
		"nothing to decode":         {[]string{"link", "decode"}, "novra link decode", "novra: what to decode is missing"},
		"an unknown command":        {[]string{"conect", "novra://x"}, "novra version", `novra: there is no command "conect"`},
	} {
		status, out, stderr := execute("", c.args...)
		if status != 2 || out != "" {
			t.Errorf("%s: status %d, output %q", name, status, out)
		}
		if !strings.HasPrefix(stderr, "usage:\n") || !strings.Contains(stderr, "  "+c.about) || !strings.HasSuffix(stderr, "\n\n"+c.reason+"\n") {
			t.Errorf("%s:\n%s", name, stderr)
		}
	}
	// The usage shown for a command is that command's, not all of it.
	if _, _, stderr := execute("", "warp", "register", "x"); strings.Contains(stderr, "novra connect") || strings.Contains(stderr, "resolvers:") {
		t.Errorf("the usage shown for one command:\n%s", stderr)
	}
	// Without arguments, and for help, it is all of the usage text and
	// nothing after it.
	if status, _, stderr := execute(""); status != 2 || stderr != usage {
		t.Errorf("no arguments: status %d\n%s", status, stderr)
	}
	if status, out, stderr := execute("", "help"); status != 0 || out != usage || stderr != "" {
		t.Errorf("help: status %d", status)
	}

	// A link keeps working when it comes wrapped in the quotation marks a
	// phone's keyboard makes of the ones that were typed.
	link, err := config.EncodeLink(config.Profile{Schema: config.SchemaVersion, ID: "cli", Name: "CLI test", Chains: []config.Chain{
		{Exit: config.Stage{Type: "relay"}, Carrier: config.Stage{Type: "direct"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, wrapped := range []string{"\u2018" + link + "\u2019", "\u201c" + link + "\u201d", "'" + link + "'", " " + link + "\n"} {
		if status, out, stderr := execute("", "link", "decode", wrapped); status != 0 || !strings.Contains(out, `"id": "cli"`) {
			t.Errorf("link decode %q: status %d, %s", wrapped[:12], status, stderr)
		}
		// Where a link or a file may be given, it is still taken for
		// the link it is.
		if p, err := loadProfile(wrapped, nil); err != nil || p.ID != "cli" {
			t.Errorf("a link given as %q: %v", wrapped[:12], err)
		}
	}
}

// warpAnswer is what the registration API answers with, as far as novra
// reads it.
const warpAnswer = `{"id": "device-1", "token": "secret-token",
  "config": {"client_id": "AQID",
    "peers": [{"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "endpoint": {"v4": "162.159.192.5:0"}}],
    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:8a36:df92:102a:9602:fa18"}}}}`

func TestWarpRegister(t *testing.T) {
	// An API that answers everything with the same device, and counts.
	var mu sync.Mutex
	var requests []string
	failing := ""
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TunnelType string `json:"tunnel_type"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		request := strings.TrimSpace(r.Method + " " + body.TunnelType)
		mu.Lock()
		requests = append(requests, request)
		fail := request == failing
		mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		io.WriteString(w, warpAnswer)
	}))
	defer api.Close()
	asked := func() string {
		mu.Lock()
		defer mu.Unlock()
		out := strings.Join(requests, ", ")
		requests = nil
		return out
	}
	// exits decodes a link and returns the options of its three exits.
	type exitOptions struct {
		PrivateKey string   `json:"private_key"`
		Endpoint   string   `json:"endpoint"`
		Addresses  []string `json:"addresses"`
		Reserved   []int    `json:"reserved"`
		Pins       []string `json:"pins"`
		Device     struct {
			ID, Token, API string
		} `json:"device"`
	}
	exits := func(link string) (config.Profile, [3]exitOptions) {
		t.Helper()
		p, err := config.DecodeLink(strings.TrimSpace(link))
		if err != nil {
			t.Fatalf("output link: %v\n%s", err, link)
		}
		if len(p.Chains) != 3 {
			t.Fatalf("the link has %d chains, want one for each tunnel", len(p.Chains))
		}
		var out [3]exitOptions
		for i, c := range p.Chains {
			if err := json.Unmarshal(c.Exit.Options, &out[i]); err != nil {
				t.Fatal(err)
			}
			if d := out[i].Device; d.ID != "device-1" || d.Token != "secret-token" || d.API != api.URL {
				t.Errorf("chain %d names the device %+v", i, d)
			}
		}
		return p, out
	}

	// Straight from this network: one registration, the second key
	// enrolled to learn of MASQUE, and the device brought back.
	status, out, stderr := execute("", "warp", "register", "-api", api.URL)
	if status != 0 {
		t.Fatalf("warp register: %d %s", status, stderr)
	}
	if got := asked(); got != "POST wireguard, PATCH, PATCH masque, PATCH wireguard" {
		t.Errorf("API requests: %s", got)
	}
	for _, want := range []string{"terms of service", "do not share", "over WireGuard; where that does not connect it tries MASQUE, and then MASQUE over HTTP/2"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q: %s", want, stderr)
		}
	}
	p, o := exits(out)
	wg, mq, h2 := o[0], o[1], o[2]
	for i, c := range p.Chains {
		if c.Carrier.Type != "direct" || len(c.Via) != 0 || c.Session != nil {
			t.Errorf("chain %d: %+v", i, c)
		}
	}
	if p.ID != "warp" || p.Name != "WARP" || p.Chains[0].Exit.Type != "warp-wg" || p.Chains[1].Exit.Type != "warp-masque" ||
		p.Chains[2].Exit.Type != "warp-masque-h2" {
		t.Errorf("profile %+v", p)
	}
	// The exit over HTTP/2 is the MASQUE exit again: the same key, the
	// same device, the same address.
	if !reflect.DeepEqual(h2, mq) {
		t.Errorf("MASQUE over HTTP/2 has %+v, over HTTP/3 %+v", h2, mq)
	}
	if len(wg.PrivateKey) != 44 || wg.Endpoint != "162.159.192.5:2408" || len(wg.Addresses) != 2 || len(wg.Reserved) != 3 || wg.Reserved[2] != 3 {
		t.Errorf("WireGuard options %+v", wg)
	}
	// The MASQUE exit has a key of its own, in PKCS #8, the endpoint the
	// API named on MASQUE's port, and the device's addresses. This API
	// names no key for the endpoint, so there is no pin.
	der, err := base64.StdEncoding.DecodeString(mq.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err != nil {
		t.Errorf("the MASQUE key: %v", err)
	} else if _, ok := key.(*ecdsa.PrivateKey); !ok {
		t.Errorf("the MASQUE key is a %T", key)
	}
	if mq.Endpoint != "162.159.192.5:443" || len(mq.Addresses) != 2 || len(mq.Pins) != 0 || mq.Reserved != nil {
		t.Errorf("MASQUE options %+v", mq)
	}

	// MASQUE first: the same link the other way round, and the device
	// left on MASQUE.
	status, out, stderr = execute("", "warp", "register", "-masque", "-api", api.URL)
	if status != 0 {
		t.Fatalf("warp register -masque: %d %s", status, stderr)
	}
	if got := asked(); got != "POST wireguard, PATCH, PATCH masque" {
		t.Errorf("API requests with -masque: %s", got)
	}
	p, _ = exits(out)
	if p.ID != "warp-masque" || p.Name != "WARP (MASQUE first)" || p.Chains[0].Exit.Type != "warp-masque" ||
		p.Chains[1].Exit.Type != "warp-masque-h2" || p.Chains[2].Exit.Type != "warp-wg" ||
		!strings.Contains(stderr, "over MASQUE; where that does not connect it tries MASQUE over HTTP/2, and then WireGuard") {
		t.Errorf("profile %+v\n%s", p, stderr)
	}

	// Another endpoint than the one the API names, for the tunnel the
	// link tries first.
	status, out, _ = execute("", "warp", "register", "-api", api.URL, "-endpoint", "188.114.96.1:894")
	if _, o := exits(out); status != 0 || o[0].Endpoint != "188.114.96.1:894" || o[1].Endpoint != "162.159.192.5:443" || o[2].Endpoint != "162.159.192.5:443" {
		t.Errorf("warp register -endpoint: status %d, endpoints %s, %s and %s", status, o[0].Endpoint, o[1].Endpoint, o[2].Endpoint)
	}
	// For MASQUE that is the endpoint of the tunnel over HTTP/3; the one
	// over HTTP/2 stays where the API said, on the port HTTPS has.
	status, out, _ = execute("", "warp", "register", "-masque", "-api", api.URL, "-endpoint", "162.159.198.2:4443")
	if _, o := exits(out); status != 0 || o[0].Endpoint != "162.159.198.2:4443" || o[1].Endpoint != "162.159.192.5:443" || o[2].Endpoint != "162.159.192.5:2408" {
		t.Errorf("warp register -masque -endpoint: status %d, endpoints %s, %s and %s", status, o[0].Endpoint, o[1].Endpoint, o[2].Endpoint)
	}
	asked()

	// An API that will not enrol the second key now: the device is
	// registered all the same, and the link has both exits, MASQUE where
	// WARP's clients look for it when they are told nothing. The exit
	// asks again when it is used.
	failing = "PATCH masque"
	status, out, stderr = execute("", "warp", "register", "-api", api.URL)
	if status != 0 || !strings.Contains(stderr, "the MASQUE exit asks again when it is used") {
		t.Fatalf("warp register with no MASQUE enrolment: %d %s", status, stderr)
	}
	if got := asked(); got != "POST wireguard, PATCH, PATCH masque" {
		t.Errorf("API requests with no MASQUE enrolment: %s", got)
	}
	if _, o := exits(out); o[1].Endpoint != "162.159.198.1:443" || len(o[1].Addresses) != 2 || len(o[1].PrivateKey) < 100 || !reflect.DeepEqual(o[1], o[2]) {
		t.Errorf("MASQUE options with no enrolment: %+v and %+v", o[1], o[2])
	}
	// Nor will it bring the device back: the WireGuard exit asks again.
	failing = "PATCH wireguard"
	status, out, stderr = execute("", "warp", "register", "-api", api.URL)
	if status != 0 || !strings.Contains(stderr, "the WireGuard exit asks again when it is used") {
		t.Fatalf("warp register with the device left on MASQUE: %d %s", status, stderr)
	}
	exits(out)
	failing = ""
	asked()

	// Through the tunnel of another link: the registration itself goes
	// through it, and the new link puts WARP on top of its relay exit.
	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		server.Serve(ctx, server.Config{
			Zone: "t.example.com", PrivateKey: priv, Policy: relay.Policy{AllowPrivate: true},
		}, conn, nil)
		close(done)
	}()
	defer func() { cancel(); <-done }()
	tunnel, err := server.ClientProfile(server.LinkOptions{Zone: "t.example.com", PublicKey: pub, Resolvers: []string{conn.LocalAddr().String()}})
	if err != nil {
		t.Fatal(err)
	}
	link, _ := config.EncodeLink(tunnel)
	status, out, stderr = execute("", "warp", "register", "-api", api.URL, "-over", link)
	if status != 0 {
		t.Fatalf("warp register -over: %d %s", status, stderr)
	}
	if got := asked(); got != "POST wireguard, PATCH, PATCH masque, PATCH wireguard" {
		t.Errorf("API requests through the tunnel: %s", got)
	}
	p, _ = exits(out)
	for i, c := range p.Chains {
		if len(c.Via) != 1 || c.Via[0].Type != "relay" || c.Session == nil || c.Wire == nil || c.Carrier.Type != "dns" {
			t.Errorf("chain %d over a tunnel: %+v", i, c)
		}
	}
	if p.ID != "warp-t-example-com" || p.Chains[0].Exit.Type != "warp-wg" || p.Chains[1].Exit.Type != "warp-masque" || p.Chains[2].Exit.Type != "warp-masque-h2" {
		t.Errorf("profile over a tunnel: %+v", p)
	}

	// A link that ends in the socks5 exit cannot carry WARP.
	socksTunnel, _ := server.ClientProfile(server.LinkOptions{
		Zone: "t.example.com", PublicKey: pub, Exit: "socks5", Resolvers: []string{"8.8.8.8"},
	})
	link, _ = config.EncodeLink(socksTunnel)
	if status, _, stderr := execute("", "warp", "register", "-api", api.URL, "-over", link); status != 1 || !strings.Contains(stderr, "relay exit") {
		t.Errorf("warp register over a socks5 link: status %d, %s", status, stderr)
	}
	for _, args := range [][]string{{"warp"}, {"warp", "status"}, {"warp", "register", "extra"}, {"warp", "register", "-endpoint", "nowhere"},
		{"warp", "prefer"}, {"warp", "prefer", "masque"}, {"warp", "prefer", "ipsec", link}, {"warp", "scan", "-masque", "-wireguard", link}} {
		if status, _, _ := execute("", args...); status != 2 {
			t.Errorf("novra %v: status %d, want 2", args, status)
		}
	}
}

// fetchThrough connects with a profile and fetches the page a stand-in's
// far end serves. It returns the chain that connected, as connect names it.
func fetchThrough(t *testing.T, ctx context.Context, p config.Profile) (string, error) {
	t.Helper()
	ch, err := buildFirst(ctx, p, slog.New(slog.DiscardHandler))
	if err != nil {
		return "", err
	}
	defer ch.Close()
	dialer, err := ch.Dialer()
	if err != nil {
		t.Fatal(err)
	}
	dst, _ := transport.ParseAddress("10.9.0.1:80")
	conn, err := dialer.DialStream(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n")
	answer, _ := io.ReadAll(conn)
	if !strings.HasSuffix(string(answer), testpeer.Body) {
		t.Errorf("%d bytes through the link's tunnel", len(answer))
	}
	return ch.String(), nil
}

// One registration, one link, all three tunnels: against a stand-in that,
// like Cloudflare, knows the device by one key at a time.
func TestWarpOneDevice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := testpeer.StartWARP(t)
	asked := func(from int) string { return strings.Join(w.Requests()[from:], " ") }
	// prefer has the command line put a tunnel's chain first.
	prefer := func(tunnel string, p config.Profile) config.Profile {
		t.Helper()
		link, _ := config.EncodeLink(p)
		status, out, stderr := execute("", "warp", "prefer", tunnel, link)
		if status != 0 {
			t.Fatalf("warp prefer %s: %d %s", tunnel, status, stderr)
		}
		p, err := config.DecodeLink(strings.TrimSpace(out))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// endpointOf returns the endpoint a link has for a tunnel.
	endpointOf := func(p config.Profile, exit string) string {
		for _, c := range p.Chains {
			if c.Exit.Type == exit {
				var o struct{ Endpoint string }
				json.Unmarshal(c.Exit.Options, &o)
				return o.Endpoint
			}
		}
		return ""
	}

	status, out, stderr := execute("", "warp", "register", "-api", w.API)
	if status != 0 {
		t.Fatalf("warp register: %d %s", status, stderr)
	}
	if got := asked(0); got != "register enable masque wireguard" || w.Tunnel() != "wireguard" {
		t.Errorf("the API was asked %q and the device is on %s", got, w.Tunnel())
	}
	p, err := config.DecodeLink(strings.TrimSpace(out))
	if err != nil {
		t.Fatal(err)
	}
	// The link has what the API said of the MASQUE endpoint: where it
	// is, and the key it presents.
	if opts := string(p.Chains[1].Exit.Options); !strings.Contains(opts, `"endpoint":"`+w.MASQUE.Endpoint+`"`) ||
		!strings.Contains(opts, `"pins":["`+w.MASQUE.Pin+`"]`) {
		t.Errorf("the link's MASQUE options: %s", opts)
	}
	// A real link has the endpoint over HTTP/2 at the same address, port
	// 443. The stand-in's listens where it could; a list of endpoints
	// could not say so, but the test can.
	withH2 := func(p config.Profile) config.Profile {
		for i, c := range p.Chains {
			if c.Exit.Type == "warp-masque-h2" {
				var options map[string]any
				json.Unmarshal(c.Exit.Options, &options)
				options["endpoint"] = w.MASQUE.EndpointH2
				c.Exit.Options, _ = json.Marshal(options)
				p.Chains[i] = c
			}
		}
		return p
	}
	p = withH2(p)

	// The link connects over WireGuard, which the device is on, and asks
	// the API nothing.
	if chain, err := fetchThrough(t, ctx, p); err != nil || !strings.HasPrefix(chain, "warp-wg") {
		t.Fatalf("connecting with the link: %q, %v", chain, err)
	}
	if got := asked(4); got != "" {
		t.Errorf("the API was asked: %s", got)
	}

	// The same link with MASQUE in front, as where WireGuard does not get
	// through: the exit moves the device, and connects.
	turned := prefer("masque", p)
	if turned.Chains[0].Exit.Type != "warp-masque" || turned.Chains[1].Exit.Type != "warp-wg" || turned.Chains[2].Exit.Type != "warp-masque-h2" {
		t.Fatalf("the link with MASQUE preferred: %+v", turned)
	}
	if chain, err := fetchThrough(t, ctx, turned); err != nil || !strings.HasPrefix(chain, "warp-masque >") {
		t.Fatalf("connecting over MASQUE: %q, %v", chain, err)
	}
	if got := asked(4); got != "masque" || w.Tunnel() != "masque" {
		t.Errorf("the API was asked %q and the device is on %s", got, w.Tunnel())
	}

	// A scan for WireGuard endpoints needs the device on WireGuard, and
	// sees to it. The endpoint goes into the WireGuard chain, wherever
	// that is in the link, and nothing else changes.
	link, _ := config.EncodeLink(turned)
	status, out, stderr = execute(w.WireGuard.Endpoint, "warp", "scan", "-wireguard", "-set", "-timeout", "2s", link, "-")
	if status != 0 || !strings.Contains(stderr, "moving it to WireGuard for the scan") || !strings.Contains(stderr, "probing 1 WARP endpoints over WireGuard") ||
		!strings.Contains(stderr, "1 of 1 endpoints answered") {
		t.Fatalf("warp scan with the device on MASQUE: %d %s", status, stderr)
	}
	if got := asked(5); !strings.HasPrefix(got, "get wireguard") || w.Tunnel() != "wireguard" {
		t.Errorf("the scan asked the API %q and the device is on %s", got, w.Tunnel())
	}
	// The endpoint went into the link once a tunnel through it had
	// carried a question and its answer.
	if !strings.Contains(stderr, "trying a tunnel through "+w.WireGuard.Endpoint) || strings.Contains(stderr, "no tunnel through") {
		t.Errorf("the trial of the endpoint: %s", stderr)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	scanned, err := config.DecodeLink(lines[len(lines)-1])
	if err != nil || len(scanned.Chains) != 3 || scanned.Chains[0].Exit.Type != "warp-masque" ||
		string(scanned.Chains[0].Exit.Options) != string(turned.Chains[0].Exit.Options) ||
		string(scanned.Chains[2].Exit.Options) != string(turned.Chains[2].Exit.Options) ||
		endpointOf(scanned, "warp-wg") != w.WireGuard.Endpoint {
		t.Errorf("the link after the scan: %v, %+v", err, scanned)
	}
	// An endpoint that answers the handshake and drops what follows, as
	// a censor may: -check says so, and -set does not take it.
	w.WireGuard.Silence(true)
	status, out, stderr = execute(w.WireGuard.Endpoint, "warp", "scan", "-wireguard", "-check", "-timeout", "2s", link, "-")
	if status != 0 || !strings.Contains(out, "dead  "+w.WireGuard.Endpoint) || !strings.Contains(out, "nothing came back through the tunnel") ||
		!strings.Contains(stderr, "through 0 of the 1 that answered, a tunnel carried data") {
		t.Errorf("warp scan -check with an endpoint that carries nothing: %d\n%s\n%s", status, out, stderr)
	}
	status, out, stderr = execute(w.WireGuard.Endpoint, "warp", "scan", "-wireguard", "-set", "-timeout", "2s", link, "-")
	if status != 1 || !strings.Contains(stderr, "the link is unchanged") || strings.Contains(out, "novra://") {
		t.Errorf("warp scan -set with an endpoint that carries nothing: %d\n%s\n%s", status, out, stderr)
	}
	w.WireGuard.Silence(false)
	status, out, stderr = execute(w.WireGuard.Endpoint, "warp", "scan", "-wireguard", "-check", "-timeout", "2s", link, "-")
	if status != 0 || !strings.Contains(out, "data  "+w.WireGuard.Endpoint) || !strings.Contains(stderr, "through 1 of the 1 that answered") {
		t.Errorf("warp scan -check: %d\n%s\n%s", status, out, stderr)
	}

	// A scan for MASQUE endpoints is what a link with MASQUE in front
	// gets when it does not say. It asks nothing of the device to probe:
	// an endpoint that presents the pinned key has answered. To put one
	// into the link it opens a tunnel through it, which moves the device.
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	before := len(w.Requests())
	list := silent.LocalAddr().String() + "\n" + w.MASQUE.Endpoint + "\n"
	status, out, stderr = execute(list, "warp", "scan", "-all", "-timeout", "1s", link, "-")
	if status != 0 || !strings.Contains(stderr, "probing 2 WARP endpoints over MASQUE") || !strings.Contains(stderr, "1 of 2 endpoints answered") ||
		!strings.Contains(out, "ok    "+w.MASQUE.Endpoint) || !strings.Contains(out, "fail  "+silent.LocalAddr().String()) || strings.Contains(out, "novra://") {
		t.Fatalf("warp scan for MASQUE: %d\n%s\n%s", status, stderr, out)
	}
	if got := asked(before); got != "" || w.Tunnel() != "wireguard" {
		t.Errorf("probing asked the API %q and the device is on %s", got, w.Tunnel())
	}
	// With a wrong endpoint in the link, -set puts the one that answers
	// in its place once a tunnel through it has carried something.
	lost := turned
	lost.Chains = append([]config.Chain(nil), turned.Chains...)
	var options map[string]any
	json.Unmarshal(lost.Chains[0].Exit.Options, &options)
	options["endpoint"] = silent.LocalAddr().String()
	lost.Chains[0].Exit.Options, _ = json.Marshal(options)
	link, _ = config.EncodeLink(lost)
	status, out, stderr = execute(list, "warp", "scan", "-masque", "-set", "-timeout", "1s", link, "-")
	if status != 0 || !strings.Contains(stderr, "trying a tunnel through "+w.MASQUE.Endpoint) {
		t.Fatalf("warp scan -masque -set: %d\n%s", status, stderr)
	}
	if got := asked(before); got != "masque" || w.Tunnel() != "masque" {
		t.Errorf("the trial asked the API %q and the device is on %s", got, w.Tunnel())
	}
	lines = strings.Split(strings.TrimSpace(out), "\n")
	found, err := config.DecodeLink(lines[len(lines)-1])
	if err != nil || endpointOf(found, "warp-masque") != w.MASQUE.Endpoint || endpointOf(found, "warp-wg") != endpointOf(lost, "warp-wg") ||
		endpointOf(found, "warp-masque-h2") != w.MASQUE.EndpointH2 {
		t.Errorf("the link after the scan for MASQUE: %v, %+v", err, found)
	}
	// An endpoint that answers the handshake and carries nothing does
	// not get into the link.
	w.MASQUE.Silence(true)
	status, out, stderr = execute(w.MASQUE.Endpoint, "warp", "scan", "-masque", "-set", "-timeout", "1s", link, "-")
	w.MASQUE.Silence(false)
	if status != 1 || !strings.Contains(stderr, "nothing came back through it") || !strings.Contains(stderr, "the link is unchanged") || strings.Contains(out, "novra://") {
		t.Errorf("warp scan -masque -set with an endpoint that carries nothing: %d\n%s", status, stderr)
	}
	// A link that reaches WARP over one tunnel has no endpoints to find
	// for the other.
	only := p
	only.Chains = p.Chains[:1]
	link, _ = config.EncodeLink(only)
	if status, _, stderr := execute("", "warp", "scan", "-masque", link); status != 1 || !strings.Contains(stderr, "does not reach WARP over MASQUE") {
		t.Errorf("warp scan -masque with a WireGuard link: %d %s", status, stderr)
	}
	if status, _, stderr := execute("", "warp", "prefer", "h2", link); status != 1 || !strings.Contains(stderr, "does not reach WARP over MASQUE over HTTP/2") {
		t.Errorf("warp prefer h2 with a WireGuard link: %d %s", status, stderr)
	}

	// Back to the link as it was made, with the device on MASQUE: the
	// WireGuard exit finds no handshake, asks, moves the device back.
	before = len(w.Requests())
	if chain, err := fetchThrough(t, ctx, p); err != nil || !strings.HasPrefix(chain, "warp-wg") {
		t.Fatalf("connecting over WireGuard with the device on MASQUE: %q, %v", chain, err)
	}
	if got := asked(before); got != "get wireguard" || w.Tunnel() != "wireguard" {
		t.Errorf("the API was asked %q and the device is on %s", got, w.Tunnel())
	}

	// Where neither WireGuard nor QUIC gets through, the tunnel over
	// HTTP/2 does: with it in front, the device is moved once more, and
	// the link connects over a stream.
	before = len(w.Requests())
	over := prefer("masque-h2", p)
	if chain, err := fetchThrough(t, ctx, over); err != nil || !strings.HasPrefix(chain, "warp-masque-h2 >") {
		t.Fatalf("connecting over HTTP/2: %q, %v", chain, err)
	}
	if got := asked(before); got != "masque" || w.Tunnel() != "masque" {
		t.Errorf("the API was asked %q and the device is on %s", got, w.Tunnel())
	}

	// Registered for MASQUE first, the device is left there, and the
	// link connects over MASQUE with nothing asked.
	status, out, stderr = execute("", "warp", "register", "-masque", "-api", w.API)
	if status != 0 {
		t.Fatalf("warp register -masque: %d %s", status, stderr)
	}
	before = len(w.Requests())
	if got := strings.Join(w.Requests()[before-3:], " "); got != "register enable masque" || w.Tunnel() != "masque" {
		t.Errorf("the API was asked %q and the device is on %s", got, w.Tunnel())
	}
	if p, err = config.DecodeLink(strings.TrimSpace(out)); err != nil {
		t.Fatal(err)
	}
	p = withH2(p)
	if chain, err := fetchThrough(t, ctx, p); err != nil || !strings.HasPrefix(chain, "warp-masque >") {
		t.Fatalf("connecting with the MASQUE-first link: %q, %v", chain, err)
	}
	if got := asked(before); got != "" {
		t.Errorf("the API was asked: %s", got)
	}

	// A link of the kind made before, with no word of the device: each
	// exit works while the device is on its tunnel, and only then.
	old := p
	old.Chains = nil
	for _, c := range p.Chains {
		var options map[string]any
		json.Unmarshal(c.Exit.Options, &options)
		delete(options, "device")
		c.Exit.Options, _ = json.Marshal(options)
		old.Chains = append(old.Chains, c)
	}
	if chain, err := fetchThrough(t, ctx, old); err != nil || !strings.HasPrefix(chain, "warp-masque >") {
		t.Errorf("an old link over MASQUE: %q, %v", chain, err)
	}
	old.Chains = old.Chains[2:]
	short, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	if chain, err := fetchThrough(t, short, old); err == nil {
		t.Errorf("an old WireGuard link connected over %s with the device on MASQUE", chain)
	}
	if got := asked(before); got != "" {
		t.Errorf("the API was asked: %s", got)
	}
}

func TestWarpScan(t *testing.T) {
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{1, 2, 3})
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	// A WARP link whose endpoint does not answer.
	options, _ := json.Marshal(map[string]any{
		"private_key":     base64.StdEncoding.EncodeToString(private),
		"peer_public_key": base64.StdEncoding.EncodeToString(peer.Public),
		"endpoint":        "127.0.0.1:1",
		"addresses":       []string{"10.9.0.2"},
		"reserved":        []int{1, 2, 3},
	})
	profile := config.Profile{Schema: config.SchemaVersion, ID: "warp", Name: "WARP", Chains: []config.Chain{{
		Exit: config.Stage{Type: "warp-wg", Options: options}, Carrier: config.Stage{Type: "direct"},
	}}}
	link, err := config.EncodeLink(profile)
	if err != nil {
		t.Fatal(err)
	}

	list := silent.LocalAddr().String() + "\n" + peer.Endpoint + "  # the one that answers\n"
	status, out, stderr := execute(list, "warp", "scan", "-set", "-all", "-timeout", "500ms", link, "-")
	if status != 0 {
		t.Fatalf("warp scan: %d %s", status, stderr)
	}
	if !strings.Contains(stderr, "1 of 2 endpoints answered") || !strings.Contains(out, "ok    "+peer.Endpoint) ||
		!strings.Contains(out, "fail  "+silent.LocalAddr().String()) {
		t.Errorf("stderr: %s\nstdout: %s", stderr, out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	got, err := config.DecodeLink(lines[len(lines)-1])
	if err != nil {
		t.Fatalf("output link: %v", err)
	}
	if opts := string(got.Chains[0].Exit.Options); !strings.Contains(opts, `"endpoint":"`+peer.Endpoint+`"`) ||
		!strings.Contains(opts, `"reserved":[1,2,3]`) || !strings.Contains(opts, `"addresses":["10.9.0.2"]`) {
		t.Errorf("new link's WireGuard options: %s", opts)
	}
	if n := peer.WrongReserved(); n != 0 {
		t.Errorf("%d probes reached the peer without the link's reserved bytes", n)
	}

	// Nothing answers: the link is left alone, and that is an error.
	if status, out, stderr := execute(silent.LocalAddr().String(), "warp", "scan", "-set", "-timeout", "200ms", link, "-"); status != 1 ||
		!strings.Contains(stderr, "no endpoint answered") || strings.Contains(out, "novra://") {
		t.Errorf("scan with no answer: status %d, %s", status, stderr)
	}
	// A link through a tunnel has nothing to scan from here, nor has one
	// without WARP.
	profile.Chains[0].Via = []config.Stage{{Type: "relay"}}
	tunnelled, _ := config.EncodeLink(profile)
	if status, _, stderr := execute("", "warp", "scan", tunnelled); status != 1 || !strings.Contains(stderr, "through a tunnel") {
		t.Errorf("scan of a link through a tunnel: status %d, %s", status, stderr)
	}
	for _, args := range [][]string{{"warp", "scan"}, {"warp", "scan", "-n", "-1", link}, {"warp", "scan", link, "a", "b"}} {
		if status, _, _ := execute("", args...); status != 2 {
			t.Errorf("novra %v: status %d, want 2", args[:2], status)
		}
	}
}
