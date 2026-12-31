// SPDX-License-Identifier: AGPL-3.0-or-later

package hostdns

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// serve answers every A question with addr, and counts the questions.
func serve(t *testing.T, addr [4]byte) (string, *atomic.Int64) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var asked atomic.Int64
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			asked.Add(1)
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			if q.Type == dnsmessage.TypeA {
				b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: addr})
			}
			if msg, err := b.Finish(); err == nil {
				conn.WriteTo(msg, from)
			}
		}
	}()
	return conn.LocalAddr().String(), &asked
}

// always returns a function that says these are the servers.
func always(servers ...string) func() []string { return func() []string { return servers } }

func TestResolver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	first, askedFirst := serve(t, [4]byte{192, 0, 2, 1})
	second, askedSecond := serve(t, [4]byte{192, 0, 2, 2})

	// Names are looked up at the servers given, all of them, not at the
	// ones Go would ask on its own.
	got, err := resolver(always(first, second)).LookupIP(ctx, "ip4", "api.example.org")
	if err != nil || len(got) != 1 || (got[0].String() != "192.0.2.1" && got[0].String() != "192.0.2.2") {
		t.Fatalf("lookup: %v, %v", got, err)
	}
	// The lookup is over with the first answer; the other server may
	// still be reading its question.
	for deadline := time.Now().Add(5 * time.Second); askedFirst.Load() == 0 || askedSecond.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatalf("asked the first %d times and the second %d times", askedFirst.Load(), askedSecond.Load())
		}
		time.Sleep(time.Millisecond)
	}

	// A server that does not answer, one that is not there and one of a
	// family there may be no route for do not stand in the way of one
	// that answers, wherever it is in the list.
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	for _, servers := range [][]string{
		{silent.LocalAddr().String(), second},
		{second, silent.LocalAddr().String()},
		{"127.0.0.1:1", "[2001:db8::1]:53", second},
		{second},
	} {
		start := time.Now()
		got, err = resolver(always(servers...)).LookupIP(ctx, "ip4", "api.example.org")
		if err != nil || len(got) != 1 || got[0].String() != "192.0.2.2" {
			t.Fatalf("lookup at %v: %v, %v", servers, got, err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("lookup at %v took %v", servers, d)
		}
	}

	// With no server that answers, the lookup fails; it does not hang.
	short, stop := context.WithTimeout(ctx, 500*time.Millisecond)
	defer stop()
	if got, err := resolver(always(silent.LocalAddr().String())).LookupIP(short, "ip4", "api.example.org"); err == nil {
		t.Errorf("lookup at a silent server: %v", got)
	}
}

func TestDialTCP(t *testing.T) {
	// Over TCP the first server that takes the connection is the one.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := dial(context.Background(), "tcp", []string{"127.0.0.1:1", ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.RemoteAddr().String() != ln.Addr().String() {
		t.Errorf("connected to %v", conn.RemoteAddr())
	}
	if _, err := dial(context.Background(), "tcp", []string{"127.0.0.1:1"}); err == nil {
		t.Error("connected to a server that is not there")
	}
}

func TestFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	content := "# Termux\nnameserver 8.8.8.8\n  nameserver   2001:4860:4860::8888  \nsearch example.org\nnameserver not-an-address\nnameserver\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := fromFile(path), []string{"8.8.8.8:53", "[2001:4860:4860::8888]:53"}; !reflect.DeepEqual(got, want) {
		t.Errorf("servers %v, want %v", got, want)
	}
	if got := fromFile(filepath.Join(t.TempDir(), "missing")); got != nil {
		t.Errorf("servers of a file that is not there: %v", got)
	}
}

// A laptop goes from one network to another while a tunnel device is up: from then on the
// engine's own lookups are asked of the resolvers of the network it is on.
func TestResolverFollowsTheNetwork(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	home, askedHome := serve(t, [4]byte{192, 0, 2, 1})
	office, _ := serve(t, [4]byte{192, 0, 2, 2})
	var on atomic.Pointer[string]
	on.Store(&home)
	var listed atomic.Int64
	r := resolver(func() []string {
		listed.Add(1)
		return []string{*on.Load()}
	})
	if n := listed.Load(); n != 1 {
		t.Errorf("the servers were asked for %d times before the device is up, want once", n)
	}
	look := func(want string) {
		t.Helper()
		if got, err := r.LookupIP(ctx, "ip4", "api.example.org"); err != nil || len(got) != 1 || got[0].String() != want {
			t.Errorf("lookup: %v, %v, want %s", got, err, want)
		}
	}
	look("192.0.2.1")
	asked := askedHome.Load()
	on.Store(&office)
	look("192.0.2.2")
	if n := askedHome.Load(); n != asked {
		t.Errorf("on the other network the first one's was asked %d times more", n-asked)
	}
}

// What the system names are the resolvers of the network it is on now. With the tunnel device
// up macOS names the device's own alone, by which the engine would ask through its own tunnel:
// the network's are then those the device says are behind it, or else those known last.
func TestUpstreams(t *testing.T) {
	was, before := named.Load(), behind.Load()
	t.Cleanup(func() { named.Store(was); behind.Store(before) })
	named.Store(nil)
	SetNetwork(nil)
	missing, path := filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "resolv.conf")
	otherwise := upstreams([]string{missing})
	if len(otherwise) == 0 {
		t.Fatal("no resolvers where no file names any")
	}
	const ours = "nameserver 198.18.110.2\n"
	for _, c := range []struct {
		file   string
		behind []string // as the device says, where it says
		want   []string
	}{
		{ours, nil, otherwise}, // left behind by a run that was killed
		{"nameserver 127.0.0.53\nnameserver 192.0.2.1\nnameserver 2001:db8::1\n", nil, []string{"192.0.2.1:53", "[2001:db8::1]:53"}},
		{ours, nil, []string{"192.0.2.1:53", "[2001:db8::1]:53"}},
		{"nameserver 192.0.2.2\n", nil, []string{"192.0.2.2:53"}},
		{ours, nil, []string{"192.0.2.2:53"}},
		// The device is up, and the machine goes to another network, to none, and to one
		// where someone has a resolver of this machine's set by hand.
		{ours, []string{"192.0.2.3:53"}, []string{"192.0.2.3:53"}},
		{ours, []string{"192.0.2.4:53", "192.0.2.5:53"}, []string{"192.0.2.4:53", "192.0.2.5:53"}},
		{ours, []string{}, []string{"192.0.2.4:53", "192.0.2.5:53"}},
		{ours, []string{"127.0.0.1:53"}, []string{"192.0.2.4:53", "192.0.2.5:53"}},
		// What the system names comes first: someone has set another by hand meanwhile.
		{"nameserver 192.0.2.6\n", []string{"192.0.2.3:53"}, []string{"192.0.2.6:53"}},
		{"# no network\n", nil, otherwise},
	} {
		if err := os.WriteFile(path, []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}
		SetNetwork(nil)
		if c.behind != nil {
			SetNetwork(always(c.behind...))
		}
		if got := upstreams([]string{missing, path}); !slices.Equal(got, c.want) {
			t.Errorf("%q, and behind it %v: %v, want %v", c.file, c.behind, got, c.want)
		}
	}
}

func TestInstallChangesNothingElsewhere(t *testing.T) {
	before := net.DefaultResolver
	Install()
	if net.DefaultResolver != before {
		t.Error("the resolver was replaced on a system that has its own")
	}
}
