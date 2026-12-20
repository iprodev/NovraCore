// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/dnswire"
)

// What a censor's resolver does with queries of a type.
type censorship int

const (
	passes     censorship = iota
	dropped               // the query goes nowhere
	refused               // answered REFUSED, not passed on
	injected              // answered with the censor's address, 10.10.34.35
	answerLost            // passed on to the server, its answer thrown away
)

// censor is a resolver in front of server that treats each record type as
// its rules say.
func censor(t *testing.T, server Endpoint, rules map[dnsmessage.Type]censorship) Endpoint {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	upstream := NewClient(server, Options{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func() {
				var p dnsmessage.Parser
				h, err := p.Start(q)
				if err != nil {
					return
				}
				question, err := p.Question()
				if err != nil {
					return
				}
				reply := func(rcode dnsmessage.RCode, inject bool) {
					b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RCode: rcode, RecursionAvailable: true})
					b.StartQuestions()
					b.Question(question)
					if inject {
						b.StartAnswers()
						b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60},
							dnsmessage.AResource{A: [4]byte{10, 10, 34, 35}})
					}
					resp, _ := b.Finish()
					pc.WriteTo(resp, from)
				}
				switch rules[question.Type] {
				case dropped:
				case refused:
					reply(dnsmessage.RCodeRefused, false)
				case injected:
					reply(dnsmessage.RCodeSuccess, true)
				case answerLost:
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					upstream.Exchange(ctx, q)
				default:
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					if resp, _, err := upstream.Exchange(ctx, q); err == nil {
						pc.WriteTo(resp, from)
					}
				}
			}()
		}
	}()
	return Endpoint{Scheme: SchemeUDP, Addr: pc.LocalAddr().(*net.UDPAddr).AddrPort()}
}

// wireServer is a tunnel server for t.example.com on loopback UDP.
func wireServer(t *testing.T) (*dnswire.Server, Endpoint, dnswire.Zone) {
	t.Helper()
	zone, err := dnswire.ParseZone("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := dnswire.NewServer(udp, dnswire.ServerConfig{Zone: zone, Profile: dnswire.Native, ResponseDelay: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-served })
	return srv, Endpoint{Scheme: SchemeUDP, Addr: udp.LocalAddr().(*net.UDPAddr).AddrPort()}, zone
}

// carry sends n packets up and n down through client and srv, the ones down
// as large as the server sends to this client, and fails unless all of
// them arrive. Packets lost on the way are sent again, as the session
// above would; one goes up all along, so that the server knows the client
// by the ID it has now.
func carry(t *testing.T, client *dnswire.ClientConn, srv *dnswire.Server, n int) (downSize int) {
	t.Helper()
	sessions := srv.Sessions()
	sessions.SetReadDeadline(time.Time{})
	var mu sync.Mutex
	seen := map[string]bool{}
	var from net.Addr
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			for i := 0; i < n; i++ {
				p := fmt.Sprintf("up %02d", i)
				mu.Lock()
				got := seen[p]
				mu.Unlock()
				if !got || i == 0 {
					client.WriteTo([]byte(p), nil)
				}
			}
			select {
			case <-done:
				return
			case <-time.After(300 * time.Millisecond):
			}
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			m, a, err := sessions.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			from = a // the latest: a client that began afresh is another
			seen[string(buf[:m])] = true
			mu.Unlock()
		}
	}()
	defer sessions.SetReadDeadline(time.Now())
	deadline := time.Now().Add(40 * time.Second)
	for {
		mu.Lock()
		all := len(seen) >= n
		mu.Unlock()
		if all {
			break
		}
		if time.Now().After(deadline) {
			mu.Lock()
			t.Fatalf("the server has %d of %d packets", len(seen), n)
		}
		time.Sleep(50 * time.Millisecond)
	}
	latest := func() (net.Addr, int) {
		mu.Lock()
		defer mu.Unlock()
		return from, srv.MaxPacketSizeFor(from)
	}
	got := map[byte]bool{}
	var gotMu sync.Mutex
	go func() {
		for {
			_, size := latest()
			for i := 0; i < n; i++ {
				gotMu.Lock()
				have := got[byte(i)]
				gotMu.Unlock()
				if !have {
					to, _ := latest()
					sessions.WriteTo(append([]byte{byte(i)}, bytes.Repeat([]byte("d"), size-1)...), to)
				}
			}
			select {
			case <-done:
				return
			case <-time.After(time.Second):
			}
		}
	}()
	buf := make([]byte, 2048)
	client.SetReadDeadline(time.Now().Add(40 * time.Second))
	for {
		gotMu.Lock()
		count := len(got)
		gotMu.Unlock()
		if count >= n {
			break
		}
		m, _, err := client.ReadFrom(buf)
		if err != nil {
			_, size := latest()
			t.Fatalf("client read after %d of %d packets of %d bytes: %v", count, n, size, err)
		}
		_, size := latest()
		if m == size {
			gotMu.Lock()
			got[buf[0]] = true
			gotMu.Unlock()
		}
	}
	_, downSize = latest()
	return downSize
}

// Each resolver is asked in the roomiest record type it lets through, and
// the tunnel goes on over all of them: one drops TXT, one answers TXT and
// AAAA as a censor does, one lets everything through.
func TestEachResolverInItsOwnRecordType(t *testing.T) {
	srv, server, zone := wireServer(t)
	noTXT := censor(t, server, map[dnsmessage.Type]censorship{dnsmessage.TypeTXT: dropped})
	onlyA := censor(t, server, map[dnsmessage.Type]censorship{dnsmessage.TypeTXT: injected, dnsmessage.TypeAAAA: refused})
	all := censor(t, server, nil)
	link := newPool([]Endpoint{noTXT, onlyA, all}, poolConfig{fanout: 1, timeout: 2 * time.Second, log: discardLogger()})
	client, err := dnswire.NewClientConn(link, dnswire.ClientConfig{Zone: zone, Profile: dnswire.Native, Auto: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	want := map[Endpoint]string{noTXT: "aaaa", onlyA: "a", all: "txt"}
	// The pool sends the most to the best, so the others are found out
	// as queries come their way.
	for deadline := time.Now().Add(60 * time.Second); ; {
		carry(t, client, srv, 30)
		wrong := ""
		for _, st := range link.Stats() {
			if st.Record != want[st.Endpoint] || !st.Alive {
				wrong += fmt.Sprintf(" %s asked in %q (alive %v), not %q;", st.Endpoint, st.Record, st.Alive, want[st.Endpoint])
			}
		}
		if wrong == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after a minute:%s", wrong)
		}
	}
}

// Where every resolver lets only A through, the tunnel goes over A, with
// packets the size of an A answer; where they pass TXT queries on to the
// server and lose its answers, the client begins afresh in the type that
// works, as the server sized its packets by the first queries.
func TestATheWholeWay(t *testing.T) {
	for name, rules := range map[string]map[dnsmessage.Type]censorship{
		"dropped":     {dnsmessage.TypeTXT: dropped, dnsmessage.TypeAAAA: dropped},
		"answer lost": {dnsmessage.TypeTXT: answerLost, dnsmessage.TypeAAAA: answerLost},
	} {
		t.Run(name, func(t *testing.T) {
			srv, server, zone := wireServer(t)
			r1, r2 := censor(t, server, rules), censor(t, server, rules)
			link := newPool([]Endpoint{r1, r2}, poolConfig{fanout: 1, timeout: time.Second, log: discardLogger()})
			client, err := dnswire.NewClientConn(link, dnswire.ClientConfig{Zone: zone, Profile: dnswire.Native, Auto: true})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			for deadline := time.Now().Add(60 * time.Second); ; {
				if size := carry(t, client, srv, 20); size > 200 {
					t.Fatalf("packets down of %d bytes: not the size of an A answer", size)
				}
				wrong := ""
				for _, st := range link.Stats() {
					if st.Record != "a" {
						wrong += fmt.Sprintf(" %s asked in %q;", st.Endpoint, st.Record)
					}
				}
				if wrong == "" {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("after a minute:%s", wrong)
				}
			}
		})
	}
}

// A resolver remembered to carry A alone starts there, and the roomier
// types are tried again once it has answered enough in its own, and kept
// when they are let through.
func TestRecordTypesRememberedAndTriedAgain(t *testing.T) {
	srv, server, zone := wireServer(t)
	all := censor(t, server, nil)
	link := newPool([]Endpoint{all}, poolConfig{fanout: 1, timeout: time.Second, rate: 1000, log: discardLogger(),
		records: map[string]string{all.String(): "a"}})
	client, err := dnswire.NewClientConn(link, dnswire.ClientConfig{Zone: zone, Profile: dnswire.Native, Auto: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if st := link.Stats()[0]; st.Record != "a" {
		t.Fatalf("starts in %q", st.Record)
	}
	for deadline := time.Now().Add(30 * time.Second); link.Stats()[0].Record != "txt"; {
		carry(t, client, srv, 10)
		if time.Now().After(deadline) {
			t.Fatalf("after 30 s still in %q", link.Stats()[0].Record)
		}
	}
}

// TestLossDoesNotMoveACarriedType: a resolver whose queries go unanswered
// in its type is moved off it only if a query in the least roomy type is
// answered meanwhile, and not before typeFailAfterCarried in a row for a
// type it has carried; one that answers as a censor does is moved at once.
func TestLossDoesNotMoveACarriedType(t *testing.T) {
	types := []dnsmessage.Type{dnsmessage.TypeTXT, dnsmessage.TypeAAAA, dnsmessage.TypeA}
	log := discardLogger()
	ask := func(r *resolver) dnsmessage.Type { return r.typeFor(types, dnsmessage.TypeTXT) }

	r := &resolver{}
	r.held(dnsmessage.TypeTXT, types, log)
	for i := 0; i < typeFailAfterCarried-1; i++ {
		r.missed(ask(r), types, false, false, time.Now(), log)
	}
	if got := ask(r); got != dnsmessage.TypeTXT || r.rec != 0 {
		t.Fatalf("after %d losses of a carried type: asked in %v, own %v", typeFailAfterCarried-1, got, types[r.rec])
	}
	r.missed(dnsmessage.TypeTXT, types, false, false, time.Now(), log)
	// Now one query goes in A, to tell the type from silence.
	if got := ask(r); got != dnsmessage.TypeA {
		t.Fatalf("after %d unanswered in a row the next query went in %v, not A", typeFailAfterCarried, got)
	}
	// Unanswered as well: the resolver is what is silent; its type stays.
	r.missed(dnsmessage.TypeA, types, false, false, time.Now(), log)
	if r.rec != 0 || ask(r) != dnsmessage.TypeTXT {
		t.Fatalf("moved to %v though A went unanswered too", types[r.rec])
	}

	fresh := &resolver{}
	for i := 0; i < typeFailAfter; i++ {
		fresh.missed(ask(fresh), types, false, false, time.Now(), log)
	}
	probe := ask(fresh)
	if probe != dnsmessage.TypeA {
		t.Fatalf("after %d unanswered in a type never carried, asked in %v, not A", typeFailAfter, probe)
	}
	fresh.held(probe, types, log)
	if fresh.rec != 0 {
		t.Fatalf("moved to %v on the answer in A alone", types[fresh.rec])
	}
	fresh.missed(ask(fresh), types, false, false, time.Now().Add(time.Millisecond), log)
	if fresh.rec != 1 {
		t.Errorf("A answered, TXT unanswered after it: asked in %v, not AAAA", types[fresh.rec])
	}

	// A answered, then TXT answered too: the TXT lost was not the type's.
	again := &resolver{}
	for i := 0; i < typeFailAfter; i++ {
		again.missed(ask(again), types, false, false, time.Now(), log)
	}
	again.held(ask(again), types, log)
	again.held(ask(again), types, log)
	again.missed(ask(again), types, false, false, time.Now().Add(time.Millisecond), log)
	if again.rec != 0 {
		t.Errorf("moved to %v though TXT was answered after A", types[again.rec])
	}

	censored := &resolver{}
	censored.missed(dnsmessage.TypeTXT, types, true, false, time.Now(), log)
	if censored.rec != 1 {
		t.Error("a censor's answer did not move it")
	}
}

// TestBackToTheRoomierType: a resolver moved to a less roomy type tries the
// roomier one with trialQueries queries once it has answered needFirst
// times in its own, not necessarily in a row; one answer brings it back,
// none has it wait twice as long.
func TestBackToTheRoomierType(t *testing.T) {
	types := []dnsmessage.Type{dnsmessage.TypeTXT, dnsmessage.TypeAAAA, dnsmessage.TypeA}
	log := discardLogger()
	r := &resolver{rec: 1}
	answer := func(n int) {
		for i := 0; i < n; i++ {
			got := r.typeFor(types, dnsmessage.TypeTXT)
			if got != dnsmessage.TypeAAAA {
				t.Fatalf("answer %d: asked in %v", i, got)
			}
			r.held(got, types, log)
			if i%5 == 2 {
				// One lost now and then: the count goes on.
				r.missed(r.typeFor(types, dnsmessage.TypeTXT), types, false, false, time.Now(), log)
			}
		}
	}
	answer(needFirst)
	var tries []dnsmessage.Type
	for i := 0; i < trialQueries+1; i++ {
		tries = append(tries, r.typeFor(types, dnsmessage.TypeTXT))
	}
	if want := []dnsmessage.Type{dnsmessage.TypeTXT, dnsmessage.TypeTXT, dnsmessage.TypeTXT, dnsmessage.TypeAAAA}; !slices.Equal(tries, want) {
		t.Fatalf("after %d answers asked in %v, want %v", needFirst, tries, want)
	}
	r.held(dnsmessage.TypeAAAA, types, log)
	for i := 0; i < trialQueries; i++ {
		r.missed(dnsmessage.TypeTXT, types, false, false, time.Now(), log)
	}
	if r.rec != 1 {
		t.Fatalf("no try answered, yet asked in %v", types[r.rec])
	}
	// The next try only after twice as many answers.
	answer(2*needFirst - 1)
	if got := r.typeFor(types, dnsmessage.TypeTXT); got != dnsmessage.TypeAAAA {
		t.Fatalf("tried again after %d answers", 2*needFirst-1)
	}
	r.held(dnsmessage.TypeAAAA, types, log)
	got := r.typeFor(types, dnsmessage.TypeTXT)
	if got != dnsmessage.TypeTXT {
		t.Fatalf("not tried after %d answers: %v", 2*needFirst, got)
	}
	r.missed(got, types, false, false, time.Now(), log)
	r.held(r.typeFor(types, dnsmessage.TypeTXT), types, log)
	if r.rec != 0 {
		t.Errorf("one try of three answered, yet asked in %v", types[r.rec])
	}
}

// A query the wire asks in a less roomy type than a resolver's own goes in
// that type, and what comes of it is learned of that type; one in a roomier
// type goes in the resolver's.
func TestTheTypeAskedIn(t *testing.T) {
	types := []dnsmessage.Type{dnsmessage.TypeTXT, dnsmessage.TypeAAAA, dnsmessage.TypeA}
	log := discardLogger()
	r := &resolver{}
	if got := r.typeFor(types, dnsmessage.TypeAAAA); got != dnsmessage.TypeAAAA {
		t.Errorf("a resolver in TXT asked in AAAA: %v", got)
	}
	for i := 0; i < typeFailAfter; i++ {
		r.missed(dnsmessage.TypeAAAA, types, false, false, time.Now(), log)
	}
	if got := r.typeFor(types, dnsmessage.TypeAAAA); got != dnsmessage.TypeA {
		t.Fatalf("after AAAA went unanswered, not asked in A: %v", got)
	}
	r.held(dnsmessage.TypeA, types, log)
	r.missed(dnsmessage.TypeAAAA, types, false, false, time.Now().Add(time.Millisecond), log)
	if r.rec != 2 {
		t.Errorf("after AAAA went unanswered and A was answered, asked in %v", types[r.rec])
	}
	for _, asked := range types[:2] {
		if got := r.typeFor(types, asked); got != dnsmessage.TypeA {
			t.Errorf("a resolver in A, asked in %v: %v", asked, got)
		}
	}
	// No roomier try for a query asked in a less roomy type.
	r.trialLeft = trialQueries
	if got := r.typeFor(types, dnsmessage.TypeA); got != dnsmessage.TypeA || r.trialOut != 0 {
		t.Errorf("a try of AAAA for a query in A: %v", got)
	}
	if got := r.typeFor(types, dnsmessage.TypeTXT); got != dnsmessage.TypeAAAA || r.trialOut != 1 {
		t.Errorf("no try of AAAA for a query in TXT: %v", got)
	}
}

// silencer is a resolver in front of another that can be made silent: as
// the line is, when it stalls.
func silencer(t *testing.T, inner Endpoint) (Endpoint, *atomic.Bool) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	silent := new(atomic.Bool)
	upstream := NewClient(inner, Options{})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if silent.Load() {
				continue
			}
			q := append([]byte(nil), buf[:n]...)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if resp, _, err := upstream.Exchange(ctx, q); err == nil && !silent.Load() {
					pc.WriteTo(resp, from)
				}
			}()
		}
	}()
	return Endpoint{Scheme: SchemeUDP, Addr: pc.LocalAddr().(*net.UDPAddr).AddrPort()}, silent
}

// TestTheLineSilentAWhile: when every resolver goes silent for ten seconds,
// as a stalled line does, nothing is counted against them: when the line
// comes back, each is asked in the record type it was asked in before, none
// is set aside or banned, and the tunnel goes on.
func TestTheLineSilentAWhile(t *testing.T) {
	srv, server, zone := wireServer(t)
	noTXT, quiet1 := silencer(t, censor(t, server, map[dnsmessage.Type]censorship{dnsmessage.TypeTXT: dropped}))
	all, quiet2 := silencer(t, censor(t, server, nil))
	other, quiet3 := silencer(t, censor(t, server, nil))
	link := newPool([]Endpoint{noTXT, all, other}, poolConfig{fanout: 1, timeout: defaultQueryTimeout, rate: 1000, log: discardLogger(),
		records: map[string]string{noTXT.String(): "aaaa"}})
	client, err := dnswire.NewClientConn(link, dnswire.ClientConfig{Zone: zone, Profile: dnswire.Native, Auto: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	want := map[Endpoint]string{noTXT: "aaaa", all: "txt", other: "txt"}
	check := func(when string) {
		t.Helper()
		for _, st := range link.Stats() {
			if st.Record != want[st.Endpoint] || !st.Alive || st.Banned {
				t.Errorf("%s: %s asked in %q (alive %v, banned %v), want %q", when, st.Endpoint, st.Record, st.Alive, st.Banned, want[st.Endpoint])
			}
		}
	}
	carry(t, client, srv, 20)
	check("before")

	for _, q := range []*atomic.Bool{quiet1, quiet2, quiet3} {
		q.Store(true)
	}
	stop := make(chan struct{})
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				client.WriteTo([]byte(fmt.Sprintf("in the silence %d", i)), nil)
			}
		}
	}()
	time.Sleep(10 * time.Second)
	for _, q := range []*atomic.Bool{quiet1, quiet2, quiet3} {
		q.Store(false)
	}
	time.Sleep(defaultQueryTimeout + time.Second) // what was asked in the silence times out
	close(stop)
	check("after ten seconds of silence")
	carry(t, client, srv, 20)
	check("once carrying again")
}
