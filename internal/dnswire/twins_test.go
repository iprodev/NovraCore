// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// startTwinServer starts a server whose queries wait up to delay for
// data, with its sessions read into got.
func startTwinServer(t *testing.T, delay time.Duration, keep time.Duration) (*Server, *net.UDPAddr, chan []byte) {
	t.Helper()
	return startTwinServerWith(t, ServerConfig{ResponseDelay: delay, TwinKeep: keep})
}

// startTwinServerWith is startTwinServer with the rest of cfg too.
func startTwinServerWith(t *testing.T, cfg ServerConfig) (*Server, *net.UDPAddr, chan []byte) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Zone, cfg.Profile = mustZone(t, "t.example.com"), Native
	srv, err := NewServer(conn, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	got := make(chan []byte, 64)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, _, err := srv.Sessions().ReadFrom(buf)
			if err != nil {
				return
			}
			got <- append([]byte(nil), buf[:n]...)
		}
	}()
	return srv, conn.LocalAddr().(*net.UDPAddr), got
}

// clientID is a new client's ID as the server knows it: the native format
// carries its first four bytes.
func clientID() ClientID {
	var id ClientID
	n := NewClientID()
	copy(id[:nativeIDLen], n[:nativeIDLen])
	return id
}

// tunnelQuery is a query of client id carrying packets, as a client with
// twins on makes it; sent twice, it is a query and its twin.
func tunnelQuery(t *testing.T, id ClientID, packets ...[]byte) []byte {
	t.Helper()
	return queryOf(t, id, true, packets...)
}

// queryOf is a query of client id carrying packets, marked as one that may
// have a twin or not.
func queryOf(t *testing.T, id ClientID, twin bool, packets ...[]byte) []byte {
	t.Helper()
	name, err := fullShape.encode(Native.AppendUpstream(nil, id, twin, packets), mustZone(t, "t.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	q, err := buildQuery(name, RecordTXT)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// answerOn reads the answer that comes on link, and when; its packets are
// nil for an empty answer.
func answerOn(t *testing.T, link udpLink, within time.Duration) ([][]byte, time.Time) {
	t.Helper()
	link.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, 4096)
	n, _, err := link.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	at := time.Now()
	payload, _, _, err := parseAnswer(buf[:n], mustZone(t, "t.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	packets, err := Native.ParseDownstream(payload)
	if err != nil {
		t.Fatal(err)
	}
	return packets, at
}

// TestATwinWaitsBesideItsPair: a twin that comes while its pair waits for
// data does not end that wait with an empty answer; both get the data
// that came, and what the query carried up is delivered once.
func TestATwinWaitsBesideItsPair(t *testing.T) {
	srv, addr, got := startTwinServer(t, time.Second, 0)
	id := clientID()
	q := tunnelQuery(t, id, []byte("up"))
	a, b := dialLink(t, addr), dialLink(t, addr)
	defer a.Close()
	defer b.Close()

	start := time.Now()
	a.WriteTo(q, nil)
	time.Sleep(100 * time.Millisecond)
	b.WriteTo(q, nil) // the twin, through another resolver
	time.Sleep(200 * time.Millisecond)
	srv.Sessions().WriteTo([]byte("down"), ClientAddr(id))

	pa, atA := answerOn(t, a, 3*time.Second)
	pb, _ := answerOn(t, b, 3*time.Second)
	if atA.Sub(start) < 250*time.Millisecond {
		t.Errorf("the pair was answered %v after it came, before the data: its twin cut its wait short", atA.Sub(start).Round(time.Millisecond))
	}
	if len(pa) != 1 || !bytes.Equal(pa[0], []byte("down")) || len(pb) != 1 || !bytes.Equal(pb[0], []byte("down")) {
		t.Fatalf("the pair got %q, its twin %q; want the data, both", pa, pb)
	}
	select {
	case p := <-got:
		if string(p) != "up" {
			t.Fatalf("delivered %q", p)
		}
	case <-time.After(time.Second):
		t.Fatal("what the query carried up was not delivered")
	}
	select {
	case p := <-got:
		t.Errorf("delivered again: %q", p)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestALateTwinGetsTheKeptAnswer: the answer to a query marked as one that
// may have a twin is kept, and a twin that comes after its pair was
// answered gets the same. The answer to a query not so marked is not: a
// copy of it that comes late, a resolver asking again, is answered as any
// query.
func TestALateTwinGetsTheKeptAnswer(t *testing.T) {
	srv, addr, _ := startTwinServer(t, 200*time.Millisecond, 0)
	id := clientID()
	a, b := dialLink(t, addr), dialLink(t, addr)
	defer a.Close()
	defer b.Close()

	srv.Sessions().WriteTo([]byte("one"), ClientAddr(id))
	q1 := queryOf(t, id, false)
	a.WriteTo(q1, nil)
	if p, _ := answerOn(t, a, 3*time.Second); len(p) != 1 || string(p[0]) != "one" {
		t.Fatalf("first answer %q", p)
	}
	srv.Sessions().WriteTo([]byte("two"), ClientAddr(id))
	b.WriteTo(q1, nil) // late, unmarked: as any query, it takes what waits
	if p, _ := answerOn(t, b, 3*time.Second); len(p) != 1 || string(p[0]) != "two" {
		t.Fatalf("a late copy of an unmarked query got %q, want what waited", p)
	}

	srv.Sessions().WriteTo([]byte("three"), ClientAddr(id))
	q2 := tunnelQuery(t, id)
	a.WriteTo(q2, nil)
	if p, _ := answerOn(t, a, 3*time.Second); len(p) != 1 || string(p[0]) != "three" {
		t.Fatalf("answer %q", p)
	}
	srv.Sessions().WriteTo([]byte("four"), ClientAddr(id))
	time.Sleep(300 * time.Millisecond)
	b.WriteTo(q2, nil)
	if p, _ := answerOn(t, b, 3*time.Second); len(p) != 1 || string(p[0]) != "three" {
		t.Fatalf("a late twin got %q, want its pair's answer", p)
	}
	// What waited is still there for the next query.
	a.WriteTo(tunnelQuery(t, id), nil)
	if p, _ := answerOn(t, a, 3*time.Second); len(p) != 1 || string(p[0]) != "four" {
		t.Fatalf("the next query got %q", p)
	}
}

// TestKeptAnswersStayWithinTheirMemory: the answers kept for twins take no
// more than is allowed for each client and in all, the oldest going first;
// they are forgotten after the time kept, and a twin whose pair's answer
// is gone is answered as any query.
func TestKeptAnswersStayWithinTheirMemory(t *testing.T) {
	const payload = 1000
	per := int64(10 * (payload + keptCost))
	tw := newTwins(15*time.Second, 3*per, per)
	now := time.Now()
	ids := []ClientID{NewClientID(), NewClientID(), NewClientID(), NewClientID()}
	key := func(c, i int) uint64 { return uint64(c)<<32 | uint64(i) }
	for c, id := range ids {
		for i := 0; i < 15; i++ {
			q := pendingResponse{id: id, key: key(c, i), twin: true}
			if v, _ := tw.arrive(q, now); v != twinFresh {
				t.Fatalf("a new query: %v", v)
			}
			if i == 0 {
				if v, _ := tw.arrive(q, now); v != twinJoined {
					t.Fatalf("a twin while its pair waits: %v", v)
				}
			}
			tw.answered(q, make([]byte, payload), now.Add(time.Duration(c*15+i)*time.Millisecond))
		}
		if _, used := tw.usage(id); used > per {
			t.Errorf("client %d keeps %d bytes, more than its %d", c, used, per)
		}
	}
	if all, _ := tw.usage(ids[0]); all > 3*per {
		t.Errorf("%d bytes kept in all, more than %d", all, 3*per)
	}
	// The first client's answers went first; the last's oldest went for
	// its own.
	at := now.Add(time.Second)
	if v, _ := tw.arrive(pendingResponse{id: ids[0], key: key(0, 14)}, at); v == twinKept {
		t.Error("the oldest client's answer is still kept with all full")
	}
	if v, _ := tw.arrive(pendingResponse{id: ids[3], key: key(3, 0)}, at); v == twinKept {
		t.Error("a client's oldest answer is still kept past its own memory")
	}
	if v, p := tw.arrive(pendingResponse{id: ids[3], key: key(3, 14)}, at); v != twinKept || len(p) != payload {
		t.Errorf("the newest answer: %v with %d bytes", v, len(p))
	}
	// After the time kept, nothing.
	later := now.Add(16 * time.Second)
	tw.expire(later)
	if v, _ := tw.arrive(pendingResponse{id: ids[3], key: key(3, 13)}, later); v != twinFresh {
		t.Errorf("an answer older than the time kept: %v", v)
	}
	if all, _ := tw.usage(ids[3]); all != 0 {
		t.Errorf("%d bytes still kept", all)
	}
}

// TestNoncesDoNotRepeat: no two of 65536 queries in a row share a nonce,
// and the nonces do not go up in steps one could see.
func TestNoncesDoNotRepeat(t *testing.T) {
	seen := make(map[uint16]bool, 1<<16)
	steps := map[uint16]int{}
	last := nextNonce()
	seen[last] = true
	for i := 1; i < 1<<16; i++ {
		n := nextNonce()
		if seen[n] {
			t.Fatalf("nonce %d again after %d queries", n, i)
		}
		seen[n] = true
		steps[n-last]++
		last = n
	}
	for step, count := range steps {
		if count > 1<<10 {
			t.Errorf("%d of the steps from one nonce to the next are %d", count, step)
		}
	}
}

// TestATwinInASmallerTypeGetsWhatFits: a twin asked in a record type with
// less room than its pair's answer gets the packets of that answer that
// fit; if none does, it waits for data that fits it, and is not answered
// empty.
func TestATwinInASmallerTypeGetsWhatFits(t *testing.T) {
	srv, addr, _ := startTwinServer(t, time.Second, 0)
	z := mustZone(t, "t.example.com")
	id := clientID()
	inTypes := func() (txt, a []byte) {
		name, err := fullShape.encode(Native.AppendUpstream(nil, id, true, nil), z)
		if err != nil {
			t.Fatal(err)
		}
		txt, _ = buildQuery(name, RecordTXT)
		a, _ = buildQuery(name, RecordA)
		return txt, a
	}
	big, small := bytes.Repeat([]byte("B"), 500), []byte("small")
	pair, twin := dialLink(t, addr), dialLink(t, addr)
	defer pair.Close()
	defer twin.Close()

	// The pair waits; its twin, in A, waits beside it. The data that
	// comes: a packet only TXT holds, and one A holds too. The two are given
	// one after the other, and now and then the first is on its way before the
	// second is there: then it is asked once more.
	var q, qa []byte
	var pp, tp [][]byte
	for try := 1; ; try++ {
		q, qa = inTypes()
		pair.WriteTo(q, nil)
		time.Sleep(100 * time.Millisecond)
		twin.WriteTo(qa, nil)
		time.Sleep(100 * time.Millisecond)
		srv.Sessions().WriteTo(big, ClientAddr(id))
		srv.Sessions().WriteTo(small, ClientAddr(id))
		pp, _ = answerOn(t, pair, 3*time.Second)
		if len(pp) == 1 && try < 5 {
			answerOn(t, twin, 3*time.Second) // the second, that fits it
			continue
		}
		tp, _ = answerOn(t, twin, 3*time.Second)
		break
	}
	if len(pp) != 2 {
		t.Fatalf("the pair got %d packets, want both", len(pp))
	}
	if len(tp) != 1 || !bytes.Equal(tp[0], small) {
		t.Fatalf("the twin in A got %d packets (%q); want the one that fits", len(tp), tp)
	}

	// Now only a packet A cannot hold: the twin waits for one it can.
	q, qa = inTypes()
	pair.WriteTo(q, nil)
	time.Sleep(100 * time.Millisecond)
	twin.WriteTo(qa, nil)
	time.Sleep(100 * time.Millisecond)
	srv.Sessions().WriteTo(big, ClientAddr(id))
	if pp, _ := answerOn(t, pair, 3*time.Second); len(pp) != 1 || len(pp[0]) != len(big) {
		t.Fatalf("the pair got %d packets", len(pp))
	}
	time.Sleep(200 * time.Millisecond)
	srv.Sessions().WriteTo(small, ClientAddr(id))
	if tp, _ := answerOn(t, twin, 3*time.Second); len(tp) != 1 || !bytes.Equal(tp[0], small) {
		t.Fatalf("the twin in A got %q; want to wait for data that fits it", tp)
	}

	// After its pair was answered, the same from the answer kept.
	q, qa = inTypes()
	srv.Sessions().WriteTo(big, ClientAddr(id))
	srv.Sessions().WriteTo(small, ClientAddr(id))
	pair.WriteTo(q, nil)
	if pp, _ := answerOn(t, pair, 3*time.Second); len(pp) != 2 {
		t.Fatalf("the pair got %d packets", len(pp))
	}
	twin.WriteTo(qa, nil)
	if tp, _ := answerOn(t, twin, 3*time.Second); len(tp) != 1 || !bytes.Equal(tp[0], small) {
		t.Fatalf("a late twin in A got %q; want what fits of the answer kept", tp)
	}
}

// TestEmptyPollsDoNotShareANameWhileAnswersAreKept: polls with nothing to
// carry, as a client sends them at 200 a second over the 15 s an answer is
// kept for a twin, never share a name: a server would take one for the
// twin of another and give it a stale answer.
func TestEmptyPollsDoNotShareANameWhileAnswersAreKept(t *testing.T) {
	z := mustZone(t, "t.example.com")
	id := NewClientID()
	seen := map[string]int{}
	for i := 0; i < 200*15; i++ {
		name, err := fullShape.encode(Native.AppendUpstream(nil, id, true, nil), z)
		if err != nil {
			t.Fatal(err)
		}
		if at, ok := seen[name.String()]; ok {
			t.Fatalf("poll %d has the name of poll %d", i, at)
		}
		seen[name.String()] = i
	}
}

// twinLink sends each query twice, through two sockets, as a pool with
// twins on does, and reads the answers of both. It says so
// (transport.Twinner), and the client marks its queries.
type twinLink struct {
	a, b    udpLink
	answers chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newTwinLink(t *testing.T, to *net.UDPAddr) *twinLink {
	l := &twinLink{a: dialLink(t, to), b: dialLink(t, to), answers: make(chan []byte, 256), closed: make(chan struct{})}
	for _, c := range []udpLink{l.a, l.b} {
		go func() {
			buf := make([]byte, 4096)
			for {
				n, _, err := c.ReadFrom(buf)
				if err != nil {
					return
				}
				select {
				case l.answers <- append([]byte(nil), buf[:n]...):
				case <-l.closed:
					return
				}
			}
		}()
	}
	return l
}

func (l *twinLink) WriteTo(p []byte, _ net.Addr) (int, error) {
	l.a.WriteTo(p, nil)
	return l.b.WriteTo(p, nil)
}

func (l *twinLink) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case msg := <-l.answers:
		return copy(p, msg), nil, nil
	case <-l.closed:
		return 0, nil, net.ErrClosed
	}
}

func (l *twinLink) Close() error {
	l.once.Do(func() {
		close(l.closed)
		l.a.Close()
		l.b.Close()
	})
	return nil
}

func (l *twinLink) Twins() bool                        { return true }
func (l *twinLink) LocalAddr() net.Addr                { return l.a.LocalAddr() }
func (l *twinLink) SetDeadline(time.Time) error        { return nil }
func (l *twinLink) SetReadDeadline(time.Time) error    { return nil }
func (l *twinLink) SetWriteDeadline(t time.Time) error { return nil }

// TestTheSlowerAnswerOfTwinsIsDropped: every query goes twice, and the
// server answers both alike; the client takes each packet once.
func TestTheSlowerAnswerOfTwinsIsDropped(t *testing.T) {
	srv, addr, got := startTwinServer(t, 200*time.Millisecond, 0)
	link := newTwinLink(t, addr)
	client, err := NewClientConn(link, ClientConfig{Zone: mustZone(t, "t.example.com"), Profile: Native, Record: RecordTXT})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.WriteTo([]byte("hello"), nil)
	select {
	case p := <-got:
		if string(p) != "hello" {
			t.Fatalf("came up: %q", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing came up")
	}
	select {
	case p := <-got:
		t.Fatalf("came up twice: %q", p)
	case <-time.After(300 * time.Millisecond):
	}
	// The server knows the client by the bytes of its ID the format
	// carries.
	from := ClientAddr(client.ClientID())
	for i := nativeIDLen; i < len(from); i++ {
		from[i] = 0
	}
	const n = 30
	for i := 0; i < n; i++ {
		srv.Sessions().WriteTo([]byte{byte(i)}, from)
	}
	seen := map[byte]int{}
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	for {
		m, _, err := client.ReadFrom(buf)
		if err != nil {
			break
		}
		if m == 1 {
			seen[buf[0]]++
		}
	}
	if len(seen) != n {
		t.Fatalf("%d of %d packets came", len(seen), n)
	}
	for p, times := range seen {
		if times != 1 {
			t.Errorf("packet %d came %d times", p, times)
		}
	}
}

// TestTwinAnswersAreToldApartByTheirQuery: of the answers to one query
// and its twin, the packets are taken once, whichever comes first, and
// whatever of them the twin's carries (asked in a less roomy type, some;
// with its pair's answer gone at the server, others). A packet sent again
// alike, in the answer to another query, is taken again.
func TestTwinAnswersAreToldApartByTheirQuery(t *testing.T) {
	big, small, other := []byte("big"), []byte("small"), []byte("other")
	r := newRecent()
	same := func(got [][]byte, want ...[]byte) bool { return samePackets(got, want) }
	if got := r.fresh([]byte("q1"), [][]byte{big, small}); !same(got, big, small) {
		t.Fatalf("first answer: %q", got)
	}
	if got := r.fresh([]byte("q1"), [][]byte{small}); !same(got) {
		t.Errorf("the twin's, in a less roomy type: %q, want nothing", got)
	}
	if got := r.fresh([]byte("q2"), [][]byte{small}); !same(got, small) {
		t.Errorf("another query's answer, with a packet sent again alike: %q", got)
	}
	if got := r.fresh([]byte("q2"), [][]byte{big, small}); !same(got, big) {
		t.Errorf("the roomier answer, after the twin's: %q, want the packet not yet taken", got)
	}
	if got := r.fresh([]byte("q2"), [][]byte{other}); !same(got, other) {
		t.Errorf("a late twin answered afresh: %q", got)
	}
	// The oldest queries are forgotten.
	for i := 0; i < recentAnswers; i++ {
		r.fresh([]byte{'n', byte(i), byte(i >> 8)}, [][]byte{other})
	}
	if got := r.fresh([]byte("q1"), [][]byte{big}); !same(got, big) {
		t.Errorf("a query forgotten: %q", got)
	}
	if len(r.taken) > recentAnswers {
		t.Errorf("%d queries remembered, more than %d", len(r.taken), recentAnswers)
	}
}

// TestAPacketSentAgainIsTakenAgain: the same packet, sent again in the
// answer to another query, as a session that resends does, is taken each
// time.
func TestAPacketSentAgainIsTakenAgain(t *testing.T) {
	srv, addr, _ := startTwinServer(t, 200*time.Millisecond, 0)
	link := newTwinLink(t, addr)
	client, err := NewClientConn(link, ClientConfig{Zone: mustZone(t, "t.example.com"), Profile: Native, Record: RecordTXT})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	from := ClientAddr(client.ClientID())
	for i := nativeIDLen; i < len(from); i++ {
		from[i] = 0
	}
	client.WriteTo([]byte("hello"), nil) // the server knows it then
	buf := make([]byte, 64)
	for i := 0; i < 5; i++ {
		srv.Sessions().WriteTo([]byte("again"), from)
		client.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := client.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "again" {
			t.Fatalf("time %d: %q, %v", i+1, buf[:n], err)
		}
	}
}

// scriptLink is a link whose queries the test takes and whose answers the
// test gives: what goes between a client and the server is the test's to
// arrange. It says it sends twins, so the client marks its queries.
type scriptLink struct {
	queries chan []byte
	answers chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newScriptLink() *scriptLink {
	return &scriptLink{queries: make(chan []byte, 256), answers: make(chan []byte, 16), closed: make(chan struct{})}
}

func (l *scriptLink) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case l.queries <- append([]byte(nil), p...):
	default: // the test takes only the queries it wants
	}
	return len(p), nil
}

func (l *scriptLink) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case msg := <-l.answers:
		return copy(p, msg), nil, nil
	case <-l.closed:
		return 0, nil, net.ErrClosed
	}
}

func (l *scriptLink) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *scriptLink) Twins() bool                        { return true }
func (l *scriptLink) LocalAddr() net.Addr                { return nil }
func (l *scriptLink) SetDeadline(time.Time) error        { return nil }
func (l *scriptLink) SetReadDeadline(time.Time) error    { return nil }
func (l *scriptLink) SetWriteDeadline(t time.Time) error { return nil }

// scriptedClient is a client over a scriptLink, and the address the server
// knows it by.
func scriptedClient(t *testing.T) (*ClientConn, *scriptLink, ClientAddr) {
	t.Helper()
	link := newScriptLink()
	client, err := NewClientConn(link, ClientConfig{Zone: mustZone(t, "t.example.com"), Profile: Native, Record: RecordTXT})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	from := ClientAddr(client.ClientID())
	for i := nativeIDLen; i < len(from); i++ {
		from[i] = 0
	}
	return client, link, from
}

// nextQuery is the next query the client sends, as it sends it.
func (l *scriptLink) nextQuery(t *testing.T) []byte {
	t.Helper()
	select {
	case q := <-l.queries:
		return q
	case <-time.After(5 * time.Second):
		t.Fatal("the client sent no query")
		return nil
	}
}

// inType is query q asked in record type rec, as another resolver asks it.
func inType(t *testing.T, q []byte, rec Record) []byte {
	t.Helper()
	parsed, err := parseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	out, err := buildQuery(parsed.question.Name, rec)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// rawAnswerOn reads the answer that comes on link, whole, and its packets.
func rawAnswerOn(t *testing.T, link udpLink, within time.Duration) ([]byte, [][]byte) {
	t.Helper()
	link.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, 4096)
	n, _, err := link.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	payload, _, _, err := parseAnswer(buf[:n], mustZone(t, "t.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	packets, err := Native.ParseDownstream(payload)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), buf[:n]...), packets
}

// takes reads from client the packets want, in any order, and fails if
// one does not come.
func takes(t *testing.T, client *ClientConn, want ...[]byte) {
	t.Helper()
	left := map[string]bool{}
	for _, w := range want {
		left[string(w)] = true
	}
	buf := make([]byte, 2048)
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer client.SetReadDeadline(time.Time{})
	for len(left) > 0 {
		n, _, err := client.ReadFrom(buf)
		if err != nil {
			var missing []string
			for w := range left {
				missing = append(missing, fmt.Sprintf("%.12q", w))
			}
			t.Fatalf("the client did not take %v: %v", missing, err)
		}
		delete(left, string(buf[:n]))
	}
}

// TestNewDataInATwinsAnswerInAnotherTypeIsTaken: a twin asked in a type
// none of its pair's answer fits waits for data of its own, and gets other
// data than its pair under the same name. The client takes both answers'
// data, whichever comes first.
func TestNewDataInATwinsAnswerInAnotherTypeIsTaken(t *testing.T) {
	for _, twinFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("twin's answer first %v", twinFirst), func(t *testing.T) {
			srv, addr, _ := startTwinServer(t, time.Second, 0)
			client, script, from := scriptedClient(t)
			pair, twin := dialLink(t, addr), dialLink(t, addr)
			defer pair.Close()
			defer twin.Close()
			big, small := bytes.Repeat([]byte("B"), 500), []byte("small")

			q := script.nextQuery(t)
			pair.WriteTo(q, nil)
			time.Sleep(100 * time.Millisecond)
			twin.WriteTo(inType(t, q, RecordA), nil)
			time.Sleep(100 * time.Millisecond)
			srv.Sessions().WriteTo(big, from)
			pairAnswer, pp := rawAnswerOn(t, pair, 3*time.Second)
			if len(pp) != 1 || !bytes.Equal(pp[0], big) {
				t.Fatalf("the pair got %d packets", len(pp))
			}
			time.Sleep(200 * time.Millisecond)
			srv.Sessions().WriteTo(small, from)
			twinAnswer, tp := rawAnswerOn(t, twin, 3*time.Second)
			if len(tp) != 1 || !bytes.Equal(tp[0], small) {
				t.Fatalf("the twin in A got %q; want data of its own", tp)
			}

			if twinFirst {
				script.answers <- twinAnswer
				script.answers <- pairAnswer
			} else {
				script.answers <- pairAnswer
				script.answers <- twinAnswer
			}
			takes(t, client, big, small)
		})
	}
}

// TestNewDataInALateTwinsAnswerIsTaken: when the answer to a twin's pair
// is no longer kept (the memory for kept answers was full), the twin is
// answered as any query, with other data than its pair, under the same
// name. The client takes it.
func TestNewDataInALateTwinsAnswerIsTaken(t *testing.T) {
	// Room for one answer kept, of a packet of up to 30 bytes.
	room := int64(keptCost + 32)
	srv, addr, _ := startTwinServerWith(t, ServerConfig{ResponseDelay: 200 * time.Millisecond, TwinMemory: room, TwinMemoryPerClient: room})
	client, script, from := scriptedClient(t)
	a, b := dialLink(t, addr), dialLink(t, addr)
	defer a.Close()
	defer b.Close()

	q1 := script.nextQuery(t)
	srv.Sessions().WriteTo([]byte("one"), from)
	a.WriteTo(q1, nil)
	first, p1 := rawAnswerOn(t, a, 3*time.Second)
	if len(p1) != 1 || string(p1[0]) != "one" {
		t.Fatalf("first answer %q", p1)
	}
	script.answers <- first
	takes(t, client, []byte("one"))

	// The next answer kept puts out the first.
	q2 := script.nextQuery(t)
	srv.Sessions().WriteTo([]byte("two"), from)
	a.WriteTo(q2, nil)
	second, p2 := rawAnswerOn(t, a, 3*time.Second)
	if len(p2) != 1 || string(p2[0]) != "two" {
		t.Fatalf("second answer %q", p2)
	}
	script.answers <- second
	takes(t, client, []byte("two"))

	// The first's twin, late: answered as any query.
	srv.Sessions().WriteTo([]byte("three"), from)
	b.WriteTo(q1, nil)
	late, p3 := rawAnswerOn(t, b, 3*time.Second)
	if len(p3) != 1 || string(p3[0]) != "three" {
		t.Fatalf("the late twin got %q; want what waited, its pair's answer no longer kept", p3)
	}
	script.answers <- late
	takes(t, client, []byte("three"))
}
