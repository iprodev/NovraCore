// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"bytes"
	"context"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func zonesOf(t *testing.T, names ...string) []Zone {
	t.Helper()
	var out []Zone
	for _, n := range names {
		out = append(out, mustZone(t, n))
	}
	return out
}

// A query goes under another name with the labels that carry data as they are, whatever
// the lengths of the two names; one that is not for the tunnel's zone does not.
func TestAQueryUnderAnotherName(t *testing.T) {
	z := mustZone(t, "t.example.com")
	for _, other := range zonesOf(t, "a.example", "www.much-longer.example.net", "example.org") {
		for _, rec := range Records {
			for _, s := range []shape{fullShape, stealthShape} {
				payload := make([]byte, s.capacityIn([]Zone{z, other}))
				for i := range payload {
					payload[i] = byte(rand.Uint32())
				}
				name, err := s.encode(payload, z)
				if err != nil {
					t.Fatal(err)
				}
				q, err := buildQuery(name, rec)
				if err != nil {
					t.Fatal(err)
				}
				under, err := Rename(q, z, other)
				if err != nil {
					t.Fatal(err)
				}
				got, err := parseQuery(under)
				if err != nil {
					t.Fatal(err)
				}
				was, _ := parseQuery(q)
				prefix, in := splitName(got.question.Name.String(), other)
				before, _ := splitName(was.question.Name.String(), z)
				if !in || prefix != before {
					t.Fatalf("%q under %s is %q", was.question.Name, other, got.question.Name)
				}
				if got.question.Type != dnsmessage.Type(rec) || got.ednsSize != ednsPayloadSize || got.header.ID != was.header.ID {
					t.Errorf("under %s: %+v", other, got)
				}
				back, err := Rename(under, other, z)
				if err != nil || !bytes.Equal(back, q) {
					t.Errorf("back from %s it is another query (%v)", other, err)
				}
			}
		}
	}
	name, _ := dnsmessage.NewName("www.example.net.")
	q, _ := buildQuery(name, RecordA)
	if _, err := Rename(q, z, mustZone(t, "a.example")); err == nil {
		t.Error("a query for a name that is not in the zone was put under another")
	}
	for cut := range len(q) {
		Rename(q[:cut], mustZone(t, "example.net"), z) // does not panic
	}
}

// One name inside another is that of the longer.
func TestTheLongerNameIsTheZone(t *testing.T) {
	zones := zonesOf(t, "example.net", "cdn.example.net")
	for name, want := range map[string]string{"abc.cdn.example.net.": "cdn.example.net", "abc.example.net.": "example.net", "CDN.example.net": "cdn.example.net"} {
		if _, z, ok := splitIn(name, zones); !ok || z.String() != want {
			t.Errorf("%q is in %q", name, z)
		}
	}
	if _, _, ok := splitIn("example.com", zones); ok {
		t.Error("another name is in one of them")
	}
	if got := OtherZones([]string{"a.example", "A.example.", "not a name", "t.example.com"}, mustZone(t, "t.example.com")); !slices.Equal(got, zonesOf(t, "a.example")) {
		t.Errorf("the names to go under: %v", got)
	}
}

// startOthers starts a server that is asked itself under the names others holds.
func startOthers(t *testing.T, others *atomic.Pointer[[]Zone]) (*Server, *net.UDPAddr) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(conn, ServerConfig{Zone: mustZone(t, "t.example.com"), Profile: Native, ResponseDelay: 100 * time.Millisecond, Others: func() []Zone { return *others.Load() }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return srv, conn.LocalAddr().(*net.UDPAddr)
}

// Under a name of others' the server answers the tunnel's queries, and refuses every other,
// as it refuses all that is not in its zone; what the names are can change as it runs.
func TestUnderANameOfOthersOnlyTheTunnelIsAnswered(t *testing.T) {
	var others atomic.Pointer[[]Zone]
	names := zonesOf(t, "a.example", "b.example")
	others.Store(&names)
	_, addr := startOthers(t, &others)
	poll := func(z Zone, rec Record) []byte {
		q, err := ProbeQuery(z, Native, rec)
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	for _, z := range names {
		for _, rec := range Records {
			if h, n := exchange(t, addr, poll(z, rec)); h.RCode != dnsmessage.RCodeSuccess || n == 0 {
				t.Errorf("a poll under %s in %s: %v, %d records", z, rec, h.RCode, n)
			}
		}
	}
	long := strings.Repeat("a", 40)
	for _, name := range []string{"a.example.", "www.a.example.", "_dmarc.a.example.", long + ".a.example.", "mfrggzdfmztwq2lk.a.example."} {
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeTXT, dnsmessage.TypeNS, dnsmessage.TypeSOA, dnsmessage.TypeMX} {
			if h, n := exchange(t, addr, rawQuery(t, name, typ, 1232)); h.RCode != dnsmessage.RCodeRefused || h.Authoritative || n != 0 {
				t.Errorf("%s %v: %v, %d records", name, typ, h.RCode, n)
			}
		}
	}
	// A poll in a type that carries nothing, and one under a name that is none of them.
	mx := poll(names[0], RecordTXT)
	i := bytes.LastIndex(mx, []byte("example\x00")) + len("example\x00")
	mx[i], mx[i+1] = 0, byte(dnsmessage.TypeMX)
	if h, _ := exchange(t, addr, mx); h.RCode != dnsmessage.RCodeRefused {
		t.Errorf("a poll in MX: %v", h.RCode)
	}
	if h, _ := exchange(t, addr, poll(mustZone(t, "c.example"), RecordTXT)); h.RCode != dnsmessage.RCodeRefused {
		t.Errorf("a poll under another name: %v", h.RCode)
	}
	more := zonesOf(t, "c.example")
	others.Store(&more)
	if h, n := exchange(t, addr, poll(more[0], RecordTXT)); h.RCode != dnsmessage.RCodeSuccess || n != 1 {
		t.Errorf("a poll under the name it is given now: %v", h.RCode)
	}
	if h, _ := exchange(t, addr, poll(names[0], RecordTXT)); h.RCode != dnsmessage.RCodeRefused {
		t.Errorf("a poll under one it had before: %v", h.RCode)
	}
}

// A query that comes under the tunnel's zone and under another name is one: its packets are
// taken once, and both get the same answer.
func TestAQueryUnderTwoNamesIsOne(t *testing.T) {
	var others atomic.Pointer[[]Zone]
	z, names := mustZone(t, "t.example.com"), zonesOf(t, "a.example")
	others.Store(&names)
	srv, addr := startOthers(t, &others)
	id := NewClientID()
	name, err := fullShape.encode(Native.AppendUpstream(nil, id, true, [][]byte{[]byte("up")}), z)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := buildQuery(name, RecordTXT)
	under, err := Rename(q, z, names[0])
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	ask := func(q []byte, z Zone) []byte {
		link := dialLink(t, addr)
		defer link.Close()
		link.WriteTo(q, nil)
		link.SetReadDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, 4096)
		n, _, err := link.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := parseResponse(b[:n], z)
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}
	sessions := srv.Sessions()
	var from net.Addr
	got := make(chan []byte, 1)
	go func() {
		n, a, _ := sessions.ReadFrom(buf)
		from = a
		sessions.WriteTo([]byte("down"), a)
		got <- bytes.Clone(buf[:n])
	}()
	first := ask(under, names[0])
	if up := <-got; string(up) != "up" {
		t.Fatalf("the server had %q", up)
	}
	if want := Native.AppendFrame(nil, []byte("down")); !bytes.Equal(first, want) {
		t.Fatalf("its answer carried %q", first)
	}
	if second := ask(q, z); !bytes.Equal(second, first) {
		t.Errorf("the copy got %q, its pair %q", second, first)
	}
	sessions.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, a, err := sessions.ReadFrom(buf); err == nil {
		t.Errorf("the packet was taken twice: %q from %v (the first from %v)", buf[:n], a, from)
	}
	if got := len(srv.sessions.clients); got != 1 {
		t.Errorf("%d clients", got)
	}
}

// The server says of a client how many packets it took, how few were left, and whether it
// asks the server itself: under a name of others', not under the zone, as through a resolver.
func TestWhatAClientTakes(t *testing.T) {
	var others atomic.Pointer[[]Zone]
	z, names := mustZone(t, "t.example.com"), zonesOf(t, "a.example")
	others.Store(&names)
	srv, addr := startOthers(t, &others)
	id := NewClientID()
	ask := func(under *Zone, packets ...[]byte) {
		t.Helper()
		name, err := fullShape.encode(Native.AppendUpstream(nil, id, false, packets), z)
		if err != nil {
			t.Fatal(err)
		}
		q, _ := buildQuery(name, RecordTXT)
		if under != nil {
			if q, err = Rename(q, z, *under); err != nil {
				t.Fatal(err)
			}
		}
		link := dialLink(t, addr)
		defer link.Close()
		link.WriteTo(q, nil)
		link.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, _, err := link.ReadFrom(make([]byte, 4096)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	ask(nil, []byte("up"))
	_, client, err := srv.Sessions().ReadFrom(make([]byte, 4096))
	if err != nil {
		t.Fatal(err)
	}
	says := func(taken, left int, itself bool) {
		t.Helper()
		if a, b, c := srv.Pace(client); a != taken || b != left || c != itself {
			t.Errorf("%d taken, %d left, itself %v; want %d, %d, %v", a, b, c, taken, left, itself)
		}
	}
	says(0, 0, false)
	big := make([]byte, srv.MaxPacketSize())
	for range 5 {
		srv.Sessions().WriteTo(big, client)
	}
	ask(nil)
	says(1, 4, false)
	ask(&names[0])
	ask(&names[0])
	says(2, 2, true)
	says(0, 0, true)
	for range 3 {
		ask(&names[0])
	}
	says(2, 0, true)
	if _, _, itself := srv.Pace(ClientAddr(NewClientID())); itself {
		t.Error("one that never asked anything asks the server itself")
	}
	time.Sleep(itselfLasts)
	ask(nil)
	says(0, 0, false)
}

// renaming is a link that has the server asked under other names, every other query.
type renaming struct {
	udpLink
	names  []string
	rename func([]byte, string) ([]byte, error)
	n      atomic.Int32
	most   atomic.Int32 // the longest name a query went under
}

func (l *renaming) OtherNames() []string                              { return l.names }
func (l *renaming) RenameWith(f func([]byte, string) ([]byte, error)) { l.rename = f }

func (l *renaming) WriteTo(p []byte, a net.Addr) (int, error) {
	n := int(l.n.Add(1))
	if n%2 == 0 {
		return l.udpLink.WriteTo(p, a)
	}
	under, err := l.rename(p, l.names[n/2%len(l.names)])
	if err != nil {
		return 0, err
	}
	if q, err := parseQuery(under); err == nil && int32(q.question.Name.Length) > l.most.Load() {
		l.most.Store(int32(q.question.Name.Length))
	}
	return l.udpLink.WriteTo(under, a)
}

// A client over a link that asks under other names carries packets both ways, as many as fit
// under the longest of them.
func TestAClientUnderTwoNames(t *testing.T) {
	var others atomic.Pointer[[]Zone]
	names := []string{"a.example", "a-longer-name.cdn.example.net"}
	zones := zonesOf(t, names...)
	others.Store(&zones)
	srv, addr := startOthers(t, &others)
	link := &renaming{udpLink: dialLink(t, addr), names: names}
	c, err := NewClientConn(link, ClientConfig{Zone: mustZone(t, "t.example.com"), Profile: Native})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if plain := upstreamMTU(Native, fullShape, zonesOf(t, "t.example.com")); c.MaxPacketSize() >= plain {
		t.Fatalf("packets of %d bytes, as if the longer name were not there (%d)", c.MaxPacketSize(), plain)
	}
	go func() {
		s, buf := srv.Sessions(), make([]byte, 4096)
		for {
			n, a, err := s.ReadFrom(buf)
			if err != nil {
				return
			}
			s.WriteTo(append([]byte("re:"), buf[:n]...), a)
		}
	}()
	want := map[string]bool{}
	for i := range 40 {
		p := bytes.Repeat([]byte{byte('a' + i%26)}, c.MaxPacketSize()-i%3)
		p[0] = byte(i)
		want["re:"+string(p)] = true
		c.WriteTo(p, nil)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4096)
	for len(want) > 0 {
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			t.Fatalf("%d packets did not come back: %v", len(want), err)
		}
		delete(want, string(buf[:n]))
	}
	if m := link.most.Load(); m > maxNameLen+1 || m < maxNameLen-3 {
		t.Errorf("the longest name was %d characters", m)
	}
}
