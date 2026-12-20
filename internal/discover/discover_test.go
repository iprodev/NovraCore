// SPDX-License-Identifier: AGPL-3.0-or-later

package discover

import (
	"context"
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/scan"
	"github.com/iprodev/novracore/server"
)

const zone = "t.example.com"

// tunnelServer runs the DNS side of a tunnel server on UDP and returns it
// as a resolver: what a recursive resolver that reaches the server is to
// a client.
func tunnelServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	z, _ := dnswire.ParseZone(zone)
	// A tunnel poll is answered at once, not held for data to come.
	srv, err := dnswire.NewServer(conn, dnswire.ServerConfig{Zone: z, Profile: dnswire.Native, ResponseDelay: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return conn.LocalAddr().String()
}

// silent returns a UDP address that never answers.
func silent(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.LocalAddr().String()
}

func profileOver(t *testing.T, resolvers ...string) (Tunnel, []byte) {
	t.Helper()
	p, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: make([]byte, 32), Resolvers: resolvers, Stealth: true, Record: "aaaa"})
	if err != nil {
		t.Fatal(err)
	}
	tun, err := TunnelOf(p.Chains[0])
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(p.Chains[0])
	return tun, raw
}

func TestTheTunnelOfAChain(t *testing.T) {
	p, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: make([]byte, 32), Resolvers: []string{"192.0.2.1", "tls://dns.example#192.0.2.2"}, Stealth: true, Record: "aaaa"})
	if err != nil {
		t.Fatal(err)
	}
	c := p.Chains[0]
	tun, err := TunnelOf(c)
	if err != nil {
		t.Fatal(err)
	}
	if tun.Zone.String() != zone || !tun.Stealth || tun.Record != dnswire.RecordAAAA || len(tun.Resolvers) != 2 {
		t.Errorf("the tunnel: %+v", tun)
	}
	// Its resolvers are replaced, and nothing else of the carrier.
	withRate := c
	withRate.Carrier.Options = json.RawMessage(`{"resolvers":["192.0.2.1"],"rate_limit":7}`)
	changed, err := WithResolvers(withRate, []string{"192.0.2.9", "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(changed.Carrier.Options); got != `{"rate_limit":7,"resolvers":["192.0.2.9","192.0.2.1"]}` {
		t.Errorf("the carrier's options became %s", got)
	}
	if changed.Digest() == withRate.Digest() || withRate.Carrier.Options == nil {
		t.Error("the chain given was changed, or the one returned was not")
	}
	// A chain over anything else has none.
	c.Carrier.Type = carrier.DirectName
	if _, err := TunnelOf(c); err != ErrNoTunnel {
		t.Errorf("a chain over the network itself: %v", err)
	}
}

func TestMerge(t *testing.T) {
	got := Merge([]string{"192.0.2.9", "192.0.2.1:53"}, []string{"192.0.2.1", "tcp://192.0.2.1", "192.0.2.9:53", "not one"})
	want := []string{"192.0.2.9", "192.0.2.1:53", "tcp://192.0.2.1", "not one"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("merged into %q, want %q", got, want)
	}
}

func TestCandidates(t *testing.T) {
	system := func() []string { return []string{"192.0.2.53:53", "8.8.8.8:53"} }
	got, err := Candidates([]string{ListOwn, ListSystem, ListIran, ListGlobal}, system, []string{"1.1.1.1"}, "192.0.2.7")
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, e := range got {
		texts = append(texts, e.String())
	}
	all := strings.Join(texts, " ")
	// Own, then the network's, then the lists, each once; what is
	// skipped not at all.
	if !strings.HasPrefix(all, "192.0.2.7:53 192.0.2.53:53 8.8.8.8:53 ") {
		t.Errorf("the order: %s", all)
	}
	for _, want := range []string{"2.189.44.44:53", "178.22.122.100:53", "10.202.10.10:53", "tls://dns.google#8.8.8.8", "https://cloudflare-dns.com/dns-query#1.1.1.1"} {
		if !strings.Contains(" "+all+" ", " "+want+" ") {
			t.Errorf("%s is not among the candidates", want)
		}
	}
	if strings.Count(" "+all+" ", " 8.8.8.8:53 ") != 1 || strings.Contains(" "+all+" ", " 1.1.1.1:53 ") {
		t.Errorf("a candidate twice, or one that was to be skipped: %s", all)
	}
	if _, err := Candidates([]string{"atlantis"}, nil, nil); err == nil {
		t.Error("a list that is not there")
	}
}

// A search finds the resolvers that reach the tunnel's server, and only
// those, the fastest first; a quick look tells the chain's own apart.
func TestFindAndReaches(t *testing.T) {
	server1, server2 := tunnelServer(t), tunnelServer(t)
	dead1, dead2 := silent(t), silent(t)
	tun, _ := profileOver(t, dead1)
	var candidates []carrier.Endpoint
	for _, r := range []string{dead1, server1, dead2, server2} {
		e, err := carrier.ParseResolver(r)
		if err != nil {
			t.Fatal(err)
		}
		candidates = append(candidates, e)
	}
	var progress []int
	found := Find(context.Background(), tun, candidates, Options{Timeout: 500 * time.Millisecond, Progress: func(done, total int, _ []scan.Result) {
		if total != 4 {
			t.Errorf("progress of %d candidates", total)
		}
		progress = append(progress, done)
	}})
	got := Strings(found)
	if len(got) != 2 || !((got[0] == server1 && got[1] == server2) || (got[0] == server2 && got[1] == server1)) {
		t.Fatalf("found %v, want the two servers", got)
	}
	if len(progress) != 4 || progress[3] != 4 {
		t.Errorf("progress told %v", progress)
	}
	// Enough is enough: the search stops once it has what it wants.
	if found := Find(context.Background(), tun, candidates, Options{Want: 1, Timeout: 500 * time.Millisecond}); len(found) != 1 {
		t.Errorf("with one wanted, %d were found", len(found))
	}
	began := time.Now()
	if !Reaches(context.Background(), tun, []string{dead1, server1}, 2*time.Second) {
		t.Error("the server is not reached")
	}
	if waited := time.Since(began); waited > time.Second {
		t.Errorf("waited %v for the resolver that does not answer", waited)
	}
	if Reaches(context.Background(), tun, []string{dead1}, 300*time.Millisecond) {
		t.Error("a resolver that does not answer reaches")
	}
	if Reaches(context.Background(), tun, nil, time.Second) {
		t.Error("none reach")
	}
}

func TestWithMASQUEConnections(t *testing.T) {
	stage := func(typ, options string) config.Stage {
		return config.Stage{Type: typ, Options: json.RawMessage(options)}
	}
	c := config.Chain{
		Exit:    stage(exit.WarpMASQUEH2Name, `{"endpoint":"192.0.2.1:443"}`),
		Via:     []config.Stage{stage(exit.WarpMASQUEH2Name, `{"endpoint":"192.0.2.2:443","connections":2}`), stage(exit.WarpMASQUEName, `{"endpoint":"192.0.2.3:443"}`)},
		Carrier: config.Stage{Type: carrier.DirectName},
	}
	got := WithMASQUEConnections(c, 4)
	connections := func(s config.Stage) any {
		var o map[string]any
		json.Unmarshal(s.Options, &o)
		return o["connections"]
	}
	if connections(got.Exit) != float64(4) || connections(got.Via[0]) != float64(2) || connections(got.Via[1]) != nil {
		t.Errorf("%s / %s / %s", got.Exit.Options, got.Via[0].Options, got.Via[1].Options)
	}
	if connections(c.Exit) != nil {
		t.Error("the chain given was changed")
	}
	if one := WithMASQUEConnections(c, 1); !reflect.DeepEqual(one, c) {
		t.Errorf("with one: %+v", one)
	}
}

func TestRecordTypesOfAChain(t *testing.T) {
	p, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: make([]byte, 32), Resolvers: []string{"192.0.2.1"}, Record: "aaaa"})
	if err != nil {
		t.Fatal(err)
	}
	c := p.Chains[0]
	auto, err := WithRecord(c, config.RecordAuto)
	if err != nil {
		t.Fatal(err)
	}
	tun, err := TunnelOf(auto)
	if err != nil || !tun.Auto || tun.Record != dnswire.RecordTXT {
		t.Errorf("auto: %+v, %v", tun, err)
	}
	if o := tun.scanOptions(time.Second, 1, false); len(o.Records) != 3 {
		t.Errorf("an auto tunnel's scan tries %v", o.Records)
	}
	a, _ := WithRecord(c, "a")
	if tun, err := TunnelOf(a); err != nil || tun.Auto || tun.Record != dnswire.RecordA {
		t.Errorf("a: %+v, %v", tun, err)
	}
	hinted, err := WithRecordHints(auto, map[string]string{"192.0.2.1:53": "aaaa"})
	if err != nil {
		t.Fatal(err)
	}
	var o map[string]any
	json.Unmarshal(hinted.Carrier.Options, &o)
	if h, _ := o["records"].(map[string]any); h["192.0.2.1:53"] != "aaaa" || o["resolvers"] == nil {
		t.Errorf("the carrier's options with hints: %s", hinted.Carrier.Options)
	}
	none, _ := WithRecordHints(hinted, nil)
	if strings.Contains(string(none.Carrier.Options), "records") {
		t.Errorf("hints not taken away: %s", none.Carrier.Options)
	}
	if got := Without([]string{"192.0.2.1", "192.0.2.2:53", "tls://dns.example#192.0.2.3"}, []string{"192.0.2.2", "192.0.2.1:53"}); len(got) != 1 || got[0] != "tls://dns.example#192.0.2.3" {
		t.Errorf("without those left out: %v", got)
	}
}

// A search that settles keeps going a while for more, faster resolvers.
func TestFindSettles(t *testing.T) {
	servers := []string{tunnelServer(t), tunnelServer(t), tunnelServer(t)}
	tun, _ := profileOver(t, servers[0])
	var candidates []carrier.Endpoint
	for _, r := range servers {
		e, _ := carrier.ParseResolver(r)
		candidates = append(candidates, e)
	}
	found := Find(context.Background(), tun, candidates, Options{Want: 1, Concurrency: 1, Timeout: 500 * time.Millisecond, Settle: time.Second})
	if len(found) != 2 {
		t.Errorf("found %d settling for one, want 2", len(found))
	}
	for _, r := range found {
		if r.Record != dnswire.RecordAAAA {
			t.Errorf("%s carried in %v", r.Resolver, r.Record)
		}
	}
	if h := RecordHints(found); len(h) != 2 {
		t.Errorf("hints %v", h)
	}
}

// tunnelServerUDPAndTCP is tunnelServer answering over UDP and TCP on one
// port: one service.
func tunnelServerUDPAndTCP(t *testing.T) (udp, tcp string) {
	t.Helper()
	for i := 0; ; i++ {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", conn.LocalAddr().String())
		if err != nil {
			conn.Close()
			if i < 10 {
				continue
			}
			t.Fatal(err)
		}
		z, _ := dnswire.ParseZone(zone)
		srv, err := dnswire.NewServer(conn, dnswire.ServerConfig{Zone: z, Profile: dnswire.Native, ResponseDelay: 50 * time.Millisecond, Listener: ln})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { srv.Serve(ctx); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		return conn.LocalAddr().String(), "tcp://" + conn.LocalAddr().String()
	}
}

// TestFindCountsServices: a search wants services, not addresses: the UDP
// and TCP of one resolver are one service, and do not end a search that
// wants two.
func TestFindCountsServices(t *testing.T) {
	aUDP, aTCP := tunnelServerUDPAndTCP(t)
	b := tunnelServer(t)
	tun, _ := profileOver(t, aUDP)
	var candidates []carrier.Endpoint
	for _, r := range []string{aUDP, aTCP, b} {
		e, err := carrier.ParseResolver(r)
		if err != nil {
			t.Fatal(err)
		}
		candidates = append(candidates, e)
	}
	found := Find(context.Background(), tun, candidates, Options{Want: 2, Timeout: time.Second})
	if n := Services(found, nil); n != 2 || len(found) < 2 {
		t.Fatalf("found %v: %d services, want 2", Strings(found), n)
	}
	one := Find(context.Background(), tun, candidates, Options{Want: 2, PerService: 1, Timeout: time.Second})
	if len(one) != 2 || Services(one, nil) != 2 {
		t.Errorf("one of a service: found %v", Strings(one))
	}
	if top := TopServices(found, 1, nil); Services(top, nil) != 1 || len(top) == 0 || top[0].RTT != found[0].RTT {
		t.Errorf("the fastest service of %v: %v", Strings(found), Strings(top))
	}
}

// TestInterleave: candidates are asked a service at a time, in turn.
func TestInterleave(t *testing.T) {
	var in []carrier.Endpoint
	for _, r := range []string{"8.8.8.8", "8.8.4.4", "1.1.1.1", "tcp://8.8.8.8", "203.0.113.5", "tcp://1.0.0.1"} {
		e, _ := carrier.ParseResolver(r)
		in = append(in, e)
	}
	var got []string
	for _, e := range Interleave(in, nil) {
		got = append(got, e.String())
	}
	want := []string{"8.8.8.8:53", "1.1.1.1:53", "203.0.113.5:53", "8.8.4.4:53", "tcp://1.0.0.1:53", "tcp://8.8.8.8:53"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("interleaved %v, want %v", got, want)
	}
}
