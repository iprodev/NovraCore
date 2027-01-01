// SPDX-License-Identifier: AGPL-3.0-or-later

package tundns

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/logsum"
)

// query builds a query for an A record of name, with an OPT record that
// says the application takes size bytes if size is not zero.
func query(t testing.TB, id uint16, name string, typ dnsmessage.Type, size int) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if size > 0 {
		b.StartAdditionals()
		var rh dnsmessage.ResourceHeader
		rh.SetEDNS0(size, dnsmessage.RCodeSuccess, false)
		b.OPTResource(rh, dnsmessage.OPTResource{})
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// server is a resolver that answers every A question with its address,
// repeated count times, unless it is told to fail; and every AAAA question
// with six, if it has that.
type server struct {
	addr  netip.Addr
	six   netip.Addr
	count int
	ttl   uint32
	rcode dnsmessage.RCode
	err   error
	wait  time.Duration
	asked atomic.Int32
	mu    sync.Mutex
	names []string
}

func (s *server) Exchange(ctx context.Context, q []byte) ([]byte, time.Duration, error) {
	s.asked.Add(1)
	if s.wait > 0 {
		select {
		case <-time.After(s.wait):
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	if s.err != nil {
		return nil, 0, s.err
	}
	var p dnsmessage.Parser
	h, _ := p.Start(q)
	asked, _ := p.Question()
	s.mu.Lock()
	s.names = append(s.names, asked.Name.String())
	s.mu.Unlock()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, RCode: s.rcode})
	b.EnableCompression()
	b.StartQuestions()
	b.Question(asked)
	b.StartAnswers()
	if s.rcode == dnsmessage.RCodeSuccess && asked.Type == dnsmessage.TypeA {
		for i := 0; i < max(s.count, 1); i++ {
			b.AResource(dnsmessage.ResourceHeader{Name: asked.Name, Class: dnsmessage.ClassINET, TTL: s.ttl}, dnsmessage.AResource{A: s.addr.As4()})
		}
	}
	if s.rcode == dnsmessage.RCodeSuccess && asked.Type == dnsmessage.TypeAAAA && s.six.IsValid() {
		for i := 0; i < max(s.count, 1); i++ {
			b.AAAAResource(dnsmessage.ResourceHeader{Name: asked.Name, Class: dnsmessage.ClassINET, TTL: s.ttl}, dnsmessage.AAAAResource{AAAA: s.six.As16()})
		}
	}
	msg, _ := b.Finish()
	return msg, time.Millisecond, nil
}

// read returns the header of a response, the name in its question and the
// addresses in its answers.
func read(t testing.TB, response []byte) (dnsmessage.Header, string, []netip.Addr) {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(response)
	if err != nil {
		t.Fatalf("a response that cannot be read: %v", err)
	}
	name := ""
	if q, err := p.Question(); err == nil {
		name = q.Name.String()
	}
	p.SkipAllQuestions()
	var addrs []netip.Addr
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if rh.Type == dnsmessage.TypeA {
			a, _ := p.AResource()
			addrs = append(addrs, netip.AddrFrom4(a.A))
		} else if rh.Type == dnsmessage.TypeAAAA {
			a, _ := p.AAAAResource()
			addrs = append(addrs, netip.AddrFrom16(a.AAAA))
		} else {
			p.SkipAnswer()
		}
	}
	return h, name, addrs
}

func TestAnswersAndRemembers(t *testing.T) {
	ctx := context.Background()
	tunnel := &server{addr: netip.MustParseAddr("192.0.2.1"), ttl: 60}
	r := New(Config{Tunnel: []Exchanger{tunnel}})

	h, name, addrs := read(t, r.Exchange(ctx, query(t, 7, "Example.COM", dnsmessage.TypeA, 0), true))
	if h.ID != 7 || !h.Response || h.RCode != dnsmessage.RCodeSuccess || name != "Example.COM." || len(addrs) != 1 || addrs[0] != tunnel.addr {
		t.Fatalf("the answer: %+v %q %v", h, name, addrs)
	}
	// Asked again, with another ID and other capitals: answered from
	// memory, as this query asked it.
	h, name, addrs = read(t, r.Exchange(ctx, query(t, 8, "eXAMPLE.com", dnsmessage.TypeA, 0), true))
	if h.ID != 8 || name != "eXAMPLE.com." || len(addrs) != 1 || tunnel.asked.Load() != 1 {
		t.Errorf("the answer from memory: %+v %q %v, the resolver asked %d times", h, name, addrs, tunnel.asked.Load())
	}
	// Another type is another question.
	if h, _, addrs = read(t, r.Exchange(ctx, query(t, 9, "example.com", dnsmessage.TypeAAAA, 0), true)); h.RCode != dnsmessage.RCodeSuccess || len(addrs) != 0 || tunnel.asked.Load() != 2 {
		t.Errorf("another type: %+v %v, asked %d times", h, addrs, tunnel.asked.Load())
	}

	// What is remembered is forgotten when it says so.
	r.mu.Lock()
	for k, e := range r.cache {
		e.until = time.Now().Add(-time.Second)
		r.cache[k] = e
	}
	r.mu.Unlock()
	r.Exchange(ctx, query(t, 10, "example.com", dnsmessage.TypeA, 0), true)
	if tunnel.asked.Load() != 3 {
		t.Errorf("after the answer was out of date the resolver was asked %d times", tunnel.asked.Load())
	}

	// Many asking the same at once ask the resolver once.
	slow := &server{addr: netip.MustParseAddr("192.0.2.2"), ttl: 60, wait: 200 * time.Millisecond}
	r = New(Config{Tunnel: []Exchanger{slow}})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			if h, _, addrs := read(t, r.Exchange(ctx, query(t, id, "busy.example", dnsmessage.TypeA, 0), true)); h.ID != id || len(addrs) != 1 {
				t.Errorf("one of many: %+v %v", h, addrs)
			}
		}(uint16(100 + i))
	}
	wg.Wait()
	if slow.asked.Load() != 1 {
		t.Errorf("twenty asking the same asked the resolver %d times", slow.asked.Load())
	}
}

func TestKeepFor(t *testing.T) {
	for ttl, want := range map[uint32]time.Duration{0: minKeep, 3: minKeep, 60: time.Minute, 86400: maxKeep} {
		s := &server{addr: netip.MustParseAddr("192.0.2.1"), ttl: ttl}
		response, _, _ := s.Exchange(context.Background(), query(t, 1, "example.com", dnsmessage.TypeA, 0))
		if got := keepFor(response); got != want {
			t.Errorf("a record of %d s is kept %v, want %v", ttl, got, want)
		}
	}
	none := &server{rcode: dnsmessage.RCodeNameError}
	response, _, _ := none.Exchange(context.Background(), query(t, 1, "missing.example", dnsmessage.TypeA, 0))
	if got := keepFor(response); got != negativeTime {
		t.Errorf("an answer without records is kept %v", got)
	}
	if keepFor([]byte{1, 2, 3}) != 0 {
		t.Error("what is no response is kept")
	}
}

// The next resolver is asked when one fails, says it failed, or is slow;
// when none answers the application is told so, and that is not kept.
func TestFailover(t *testing.T) {
	ctx := context.Background()
	good := &server{addr: netip.MustParseAddr("192.0.2.3"), ttl: 60}
	for what, first := range map[string]*server{
		"an error":  {err: errors.New("down")},
		"a failure": {rcode: dnsmessage.RCodeServerFailure},
		"a refusal": {rcode: dnsmessage.RCodeRefused},
	} {
		r := New(Config{Tunnel: []Exchanger{first, good}})
		if h, _, addrs := read(t, r.Exchange(ctx, query(t, 1, "example.com", dnsmessage.TypeA, 0), true)); h.RCode != dnsmessage.RCodeSuccess || len(addrs) != 1 || addrs[0] != good.addr {
			t.Errorf("after %s: %+v %v", what, h, addrs)
		}
	}
	// A name that does not exist is an answer, not a failure.
	missing := &server{rcode: dnsmessage.RCodeNameError}
	before := good.asked.Load()
	r := New(Config{Tunnel: []Exchanger{missing, good}})
	if h, _, _ := read(t, r.Exchange(ctx, query(t, 1, "missing.example", dnsmessage.TypeA, 0), true)); h.RCode != dnsmessage.RCodeNameError || good.asked.Load() != before {
		t.Errorf("a name that does not exist: %+v, the second resolver asked %d times", h, good.asked.Load()-before)
	}

	down := &server{err: errors.New("down")}
	r = New(Config{Tunnel: []Exchanger{down}})
	for i := 0; i < 2; i++ {
		h, name, _ := read(t, r.Exchange(ctx, query(t, 5, "example.com", dnsmessage.TypeA, 0), true))
		if h.RCode != dnsmessage.RCodeServerFailure || h.ID != 5 || name != "example.com." {
			t.Errorf("with no resolver answering: %+v %q", h, name)
		}
	}
	if down.asked.Load() != 2 {
		t.Errorf("a failure was kept: asked %d times", down.asked.Load())
	}
	if h, _, _ := read(t, New(Config{}).Exchange(ctx, query(t, 5, "example.com", dnsmessage.TypeA, 0), true)); h.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("with no resolvers: %+v", h)
	}
	// A caller that gives up is answered at once, with a failure.
	slow := &server{addr: netip.MustParseAddr("192.0.2.4"), wait: 2 * time.Second}
	r = New(Config{Tunnel: []Exchanger{slow}})
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if h, _, _ := read(t, r.Exchange(short, query(t, 5, "slow.example", dnsmessage.TypeA, 0), true)); h.RCode != dnsmessage.RCodeServerFailure || time.Since(start) > time.Second {
		t.Errorf("a caller that gave up: %+v after %v", h, time.Since(start))
	}
}

// The next resolver is asked beside one that has not answered in attemptTime, and the answer
// of either is taken for as long as the query may take: over a slow tunnel each takes so
// long. Whoever is asked still once one answered is told that it is over.
func TestALateAnswerIsTaken(t *testing.T) {
	addr := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	for _, c := range []struct {
		name          string
		first, second time.Duration
		want          string
		took          time.Duration
	}{
		{"the first in time", 3 * time.Second, time.Second, "192.0.2.1", 3 * time.Second},
		{"the first, late", 6 * time.Second, 5 * time.Second, "192.0.2.1", 6 * time.Second},
		{"the second", 9 * time.Second, 2 * time.Second, "192.0.2.2", 6 * time.Second},
		{"the second, late", time.Hour, 5500 * time.Millisecond, "192.0.2.2", 9500 * time.Millisecond},
		{"neither", time.Hour, time.Hour, "", 10 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first := &server{addr: addr("192.0.2.1"), ttl: 60, wait: c.first}
				second := &server{addr: addr("192.0.2.2"), ttl: 60, wait: c.second}
				r := New(Config{Tunnel: []Exchanger{first, second}})
				at := time.Now()
				h, _, addrs := read(t, r.Exchange(context.Background(), query(t, 1, "example.com", dnsmessage.TypeA, 0), true))
				if took := time.Since(at); took != c.took {
					t.Errorf("it took %v, not %v", took, c.took)
				}
				if c.want == "" && h.RCode != dnsmessage.RCodeServerFailure || c.want != "" && (len(addrs) != 1 || addrs[0] != addr(c.want)) {
					t.Errorf("%+v %v, want %s", h, addrs, c.want)
				}
				if asked := second.asked.Load() == 1; asked != (c.first > attemptTime) {
					t.Errorf("the second was asked: %v", asked)
				}
			})
		})
	}
}

// away is a resolver through a tunnel whose connection is lost, with the queries on it, some
// time after it begins, and there again later: until then it cannot be asked at all.
type away struct {
	server
	lost, back time.Time
}

var errAway = errors.New("dial: network unreachable: not connected")

func (a *away) Exchange(ctx context.Context, q []byte) ([]byte, time.Duration, error) {
	now := time.Now()
	switch {
	case now.Before(a.lost):
		time.Sleep(a.lost.Sub(now)) // the line stands
		fallthrough
	case now.Before(a.back):
		a.asked.Add(1)
		return nil, 0, errAway
	}
	return a.server.Exchange(ctx, q)
}

// A name whose query waited when the tunnel's connection was lost is asked again until the
// next is there, for as long as it may take. One that is asked while there is none fails at
// once, as does one whose resolver answers that it cannot tell.
func TestANameThatLostItsConnectionIsAskedAgain(t *testing.T) {
	for _, c := range []struct {
		name       string
		at         time.Duration // when it is asked
		lost, back time.Duration
		rcode      dnsmessage.RCode
		found      bool
		took       time.Duration
	}{
		{"back in time", 0, 3 * time.Second, 4 * time.Second, 0, true, 4 * time.Second},
		{"not back in time", 0, 3 * time.Second, time.Hour, 0, false, 10 * time.Second},
		{"asked while there is none", 3500 * time.Millisecond, 3 * time.Second, 4 * time.Second, 0, false, 0},
		{"a resolver that cannot tell", 0, 0, 0, dnsmessage.RCodeRefused, false, time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				began := time.Now()
				resolver := func() *away {
					a := &away{lost: began.Add(c.lost), back: began.Add(c.back)}
					a.addr, a.ttl, a.rcode = netip.MustParseAddr("192.0.2.1"), 60, c.rcode
					if c.rcode != 0 {
						a.wait = 500 * time.Millisecond
					}
					return a
				}
				r := New(Config{Tunnel: []Exchanger{resolver(), resolver()}, Again: func(err error) bool { return err == errAway }})
				time.Sleep(c.at)
				at := time.Now()
				h, _, addrs := read(t, r.Exchange(context.Background(), query(t, 1, "example.com", dnsmessage.TypeA, 0), true))
				if took := time.Since(at); took < c.took || took > c.took+againAfter {
					t.Errorf("it took %v, not %v", took, c.took)
				}
				if found := h.RCode == dnsmessage.RCodeSuccess && len(addrs) == 1; found != c.found {
					t.Errorf("%+v %v", h, addrs)
				}
			})
		})
	}
}

// A name the rules send directly is asked of the network's own resolvers. Where none of them
// has answered in attemptTime, however many there are, those through the tunnel are asked as
// well, and at once where none of them can; the first answer is taken, whosever it is.
func TestTheNetworksOwnAreNotWaitedForAlone(t *testing.T) {
	const never = time.Hour
	own := func(waits ...time.Duration) (list []*server) {
		for i, wait := range waits {
			list = append(list, &server{addr: netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), ttl: 60, wait: wait})
		}
		return list
	}
	down := func(list []*server) []*server {
		for _, s := range list {
			s.err = errors.New("down")
		}
		return list
	}
	knowsNone := func(list []*server) []*server {
		for _, s := range list {
			s.rcode = dnsmessage.RCodeNameError
		}
		return list
	}
	for _, c := range []struct {
		name    string
		network []*server
		tunnel  *server
		want    string
		took    time.Duration
		beside  bool // those through the tunnel are asked
	}{
		{"in time", own(3500 * time.Millisecond), own(300 * time.Millisecond)[0], "10.0.0.1", 3500 * time.Millisecond, false},
		{"silent", own(never), own(300 * time.Millisecond)[0], "192.0.2.1", 4300 * time.Millisecond, true},
		{"two that are silent", own(never, never), own(300 * time.Millisecond)[0], "192.0.2.1", 4300 * time.Millisecond, true},
		{"the second answers", own(never, 100*time.Millisecond), own(300 * time.Millisecond)[0], "10.0.0.2", 4100 * time.Millisecond, true},
		{"late, and the tunnel later", own(6 * time.Second), own(never)[0], "10.0.0.1", 6 * time.Second, true},
		{"late, and no tunnel", own(6 * time.Second), down(own(0))[0], "10.0.0.1", 6 * time.Second, true},
		{"none can", down(own(0, 200*time.Millisecond)), own(300 * time.Millisecond)[0], "192.0.2.1", 500 * time.Millisecond, true},
		{"nor can the tunnel's", down(own(0)), down(own(time.Second))[0], "", time.Second, true},
		{"no one answers", own(never), own(never)[0], "", queryTime, true},
		{"a name that is only inside", own(6 * time.Second), knowsNone(own(300 * time.Millisecond))[0], "10.0.0.1", 6 * time.Second, true},
		{"one that no one knows, or only inside", own(never), knowsNone(own(300 * time.Millisecond))[0], "", queryTime, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c.tunnel.addr = netip.MustParseAddr("192.0.2.1")
				var log bytes.Buffer
				cfg := Config{
					Tunnel: []Exchanger{c.tunnel},
					Route:  func(string) Action { return Direct },
					Logger: slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})),
				}
				var network []Exchanger
				for _, s := range c.network {
					network = append(network, s)
				}
				cfg.Local = func() []Exchanger { return network }
				r := New(cfg)
				at := time.Now()
				h, _, addrs := read(t, r.Exchange(context.Background(), query(t, 1, "bank.example", dnsmessage.TypeA, 0), true))
				if took := time.Since(at); took != c.took {
					t.Errorf("it took %v, not %v", took, c.took)
				}
				if c.want == "" && h.RCode != dnsmessage.RCodeServerFailure || c.want != "" && (len(addrs) != 1 || addrs[0].String() != c.want) {
					t.Errorf("%+v %v, want %s", h, addrs, c.want)
				}
				if beside := c.tunnel.asked.Load() == 1; beside != c.beside || c.tunnel.asked.Load() > 1 {
					t.Errorf("the tunnel's were asked %d times", c.tunnel.asked.Load())
				}
				if said := strings.Contains(log.String(), "the network's own resolvers do not answer"); said != c.beside {
					t.Errorf("that the tunnel's are asked is said: %v\n%s", said, log.String())
				}
				if said := strings.Contains(log.String(), `a name was not resolved" name=bank.example type=TypeA through="local and tunnel"`); said != (c.want == "") {
					t.Errorf("that no one answered is said: %v\n%s", said, log.String())
				}
			})
		})
	}
}

// A name for the tunnel is never asked of the network, whatever becomes of it there: the
// network would see which it is.
func TestANameForTheTunnelIsNotAskedOfTheNetwork(t *testing.T) {
	for what, tunnel := range map[string]*server{"silent": {wait: time.Hour}, "down": {err: errors.New("down")}, "refuses": {rcode: dnsmessage.RCodeRefused}} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				network := &server{addr: netip.MustParseAddr("10.0.0.1"), ttl: 60}
				r := New(Config{Tunnel: []Exchanger{tunnel}, Local: func() []Exchanger { return []Exchanger{network} }, Route: func(string) Action { return Tunnel }})
				if h, _, _ := read(t, r.Exchange(context.Background(), query(t, 1, "example.com", dnsmessage.TypeA, 0), true)); h.RCode != dnsmessage.RCodeServerFailure {
					t.Errorf("%+v", h)
				}
				if n := network.asked.Load(); n != 0 {
					t.Errorf("the network was asked %d times", n)
				}
			})
		})
	}
}

// The routing rules decide where a name is asked.
func TestRouted(t *testing.T) {
	ctx := context.Background()
	tunnel := &server{addr: netip.MustParseAddr("192.0.2.1"), ttl: 60}
	local := &server{addr: netip.MustParseAddr("10.0.0.1"), ttl: 60}
	route := func(name string) Action {
		switch {
		case name == "ir" || strings.HasSuffix(name, ".ir"):
			return Direct
		case strings.HasSuffix(name, "blocked.example"):
			return Block
		}
		return Tunnel
	}
	network := []Exchanger{local}
	r := New(Config{Tunnel: []Exchanger{tunnel}, Local: func() []Exchanger { return network }, Route: route})
	if _, _, addrs := read(t, r.Exchange(ctx, query(t, 1, "Bank.IR", dnsmessage.TypeA, 0), true)); len(addrs) != 1 || addrs[0] != local.addr {
		t.Errorf("a name the rules send directly: %v", addrs)
	}
	if _, _, addrs := read(t, r.Exchange(ctx, query(t, 2, "example.com", dnsmessage.TypeA, 0), true)); len(addrs) != 1 || addrs[0] != tunnel.addr {
		t.Errorf("a name for the tunnel: %v", addrs)
	}
	h, name, addrs := read(t, r.Exchange(ctx, query(t, 3, "www.blocked.example", dnsmessage.TypeA, 0), true))
	if h.RCode != dnsmessage.RCodeNameError || h.ID != 3 || name != "www.blocked.example." || len(addrs) != 0 {
		t.Errorf("a name the rules refuse: %+v %q %v", h, name, addrs)
	}
	if tunnel.asked.Load() != 1 || local.asked.Load() != 1 {
		t.Errorf("asked: tunnel %d, local %d", tunnel.asked.Load(), local.asked.Load())
	}
	// The network is another by now, and has its own.
	elsewhere := &server{addr: netip.MustParseAddr("10.0.0.2"), ttl: 60}
	network = []Exchanger{elsewhere}
	if _, _, addrs := read(t, r.Exchange(ctx, query(t, 4, "shop.ir", dnsmessage.TypeA, 0), true)); len(addrs) != 1 || addrs[0] != elsewhere.addr || local.asked.Load() != 1 {
		t.Errorf("on another network: %v", addrs)
	}
	// Without resolvers of the network's own, such names go through the
	// tunnel like the rest.
	network = nil
	for _, r := range []*Resolver{r, New(Config{Tunnel: []Exchanger{tunnel}, Route: route})} {
		if _, _, addrs := read(t, r.Exchange(ctx, query(t, 4, "news.ir", dnsmessage.TypeA, 0), true)); len(addrs) != 1 || addrs[0] != tunnel.addr {
			t.Errorf("a direct name without local resolvers: %v", addrs)
		}
	}
}

// Over UDP an answer larger than the application takes is cut and marked;
// over TCP it is whole.
func TestTruncation(t *testing.T) {
	ctx := context.Background()
	big := &server{addr: netip.MustParseAddr("192.0.2.1"), ttl: 60, count: 100} // about 1.6 kB
	r := New(Config{Tunnel: []Exchanger{big}})
	for size, wantCut := range map[int]bool{0: true, 512: true, 1232: true, 4096: true} {
		h, name, addrs := read(t, r.Exchange(ctx, query(t, 1, "big.example", dnsmessage.TypeA, size), true))
		if h.Truncated != wantCut || name != "big.example." || (wantCut && len(addrs) != 0) {
			t.Errorf("an application that takes %d: %+v %q, %d records", size, h, name, len(addrs))
		}
	}
	if h, _, addrs := read(t, r.Exchange(ctx, query(t, 1, "big.example", dnsmessage.TypeA, 0), false)); h.Truncated || len(addrs) != 100 {
		t.Errorf("over TCP: %+v, %d records", h, len(addrs))
	}
	medium := &server{addr: netip.MustParseAddr("192.0.2.1"), ttl: 60, count: 50} // about 850 bytes
	r = New(Config{Tunnel: []Exchanger{medium}})
	if h, _, addrs := read(t, r.Exchange(ctx, query(t, 1, "medium.example", dnsmessage.TypeA, 0), true)); !h.Truncated || len(addrs) != 0 {
		t.Errorf("850 bytes for an application that takes 512: %+v, %d records", h, len(addrs))
	}
	if h, _, addrs := read(t, r.Exchange(ctx, query(t, 1, "medium.example", dnsmessage.TypeA, 1232), true)); h.Truncated || len(addrs) != 50 {
		t.Errorf("850 bytes for an application that takes 1232: %+v, %d records", h, len(addrs))
	}
}

func TestNotQueries(t *testing.T) {
	ctx := context.Background()
	r := New(Config{Tunnel: []Exchanger{&server{addr: netip.MustParseAddr("192.0.2.1")}}})
	for what, msg := range map[string][]byte{
		"nothing":    nil,
		"too short":  {1, 2, 3},
		"a response": New(Config{}).Exchange(ctx, query(t, 1, "example.com", dnsmessage.TypeA, 0), true),
	} {
		if got := r.Exchange(ctx, msg, true); got != nil {
			t.Errorf("%s was answered: %v", what, got)
		}
	}
	// A header that asks nothing, or for something else than a lookup.
	none := []byte{0, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if h, _, _ := read(t, r.Exchange(ctx, none, true)); h.ID != 9 || h.RCode != dnsmessage.RCodeFormatError || !h.Response {
		t.Errorf("a query without a question: %+v", h)
	}
	update := query(t, 3, "example.com", dnsmessage.TypeA, 0)
	update[2] |= 5 << 3
	if h, _, _ := read(t, r.Exchange(ctx, update, true)); h.RCode != dnsmessage.RCodeNotImplemented {
		t.Errorf("an update: %+v", h)
	}
}

func FuzzExchange(f *testing.F) {
	f.Add(query(f, 1, "example.com", dnsmessage.TypeA, 0))
	f.Add(query(f, 2, "example.ir", dnsmessage.TypeAAAA, 4096))
	f.Add([]byte{0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w'})
	r := New(Config{Tunnel: []Exchanger{&server{addr: netip.MustParseAddr("192.0.2.1"), ttl: 60, count: 3}}})
	f.Fuzz(func(t *testing.T, msg []byte) {
		for _, udp := range []bool{true, false} {
			response := r.Exchange(context.Background(), msg, udp)
			if response == nil {
				continue
			}
			var p dnsmessage.Parser
			h, err := p.Start(response)
			if err != nil || !h.Response || h.ID != uint16(msg[0])<<8|uint16(msg[1]) {
				t.Fatalf("the answer to %x: %x: %v", msg, response, err)
			}
			if udp && len(response) > MaxUDP {
				t.Fatalf("%d bytes over UDP", len(response))
			}
		}
	})
}

// With NoIPv6 a question for an IPv6 address is answered at once, with no
// address and no error, so that applications use IPv4; the rest as ever.
func TestNoIPv6(t *testing.T) {
	ctx := context.Background()
	tunnel := &server{addr: netip.MustParseAddr("192.0.2.1"), ttl: 60}
	r := New(Config{Tunnel: []Exchanger{tunnel}, NoIPv6: true})
	h, name, addrs := read(t, r.Exchange(ctx, query(t, 7, "example.com", dnsmessage.TypeAAAA, 0), true))
	if h.RCode != dnsmessage.RCodeSuccess || !h.Response || h.ID != 7 || name != "example.com." || len(addrs) != 0 {
		t.Errorf("AAAA: %+v %q %v", h, name, addrs)
	}
	if tunnel.asked.Load() != 0 {
		t.Errorf("the resolver was asked for an IPv6 address")
	}
	if _, _, addrs := read(t, r.Exchange(ctx, query(t, 8, "example.com", dnsmessage.TypeA, 0), true)); len(addrs) != 1 {
		t.Errorf("A: %v", addrs)
	}
}

// A name whose IPv6 addresses would be looked for in vain has none, for as long as that is so: what it
// was found to have is remembered, and not asked for again.
func TestInVain(t *testing.T) {
	ctx := context.Background()
	tunnel := &server{addr: netip.MustParseAddr("192.0.2.1"), six: netip.MustParseAddr("2001:db8::1"), count: 2, ttl: 60}
	vain, asked := true, 0
	r := New(Config{Tunnel: []Exchanger{tunnel}, InVain: func(name string, addrs []netip.Addr) bool {
		if asked++; name != "example.com" || len(addrs) != 2 || addrs[0] != tunnel.six {
			t.Errorf("asked of %q at %v", name, addrs)
		}
		return vain
	}})
	for i, want := range []int{0, 2, 0} {
		vain = want == 0
		h, name, addrs := read(t, r.Exchange(ctx, query(t, 7, "example.com", dnsmessage.TypeAAAA, 0), true))
		if h.RCode != dnsmessage.RCodeSuccess || !h.Response || h.ID != 7 || name != "example.com." || len(addrs) != want {
			t.Errorf("AAAA, %d: %+v %q %v", i, h, name, addrs)
		}
	}
	if n := tunnel.asked.Load(); n != 1 {
		t.Errorf("the resolver was asked %d times", n)
	}
	// IPv4 is never in vain, nor is an answer that names no address.
	if _, _, addrs := read(t, r.Exchange(ctx, query(t, 8, "example.com", dnsmessage.TypeA, 0), true)); len(addrs) != 2 {
		t.Errorf("A: %v", addrs)
	}
	tunnel.six = netip.Addr{}
	r.Exchange(ctx, query(t, 9, "four.example", dnsmessage.TypeAAAA, 0), true)
	if asked != 3 {
		t.Errorf("asked whether it is in vain %d times", asked)
	}
}

// failing is a resolver that never answers.
type failing struct{}

func (failing) Exchange(context.Context, []byte) ([]byte, time.Duration, error) {
	return nil, 0, errors.New("no answer from resolver")
}

// While there is no connection the names are in the line that all that is asked for then has,
// and not in one each.
func TestNotResolvedWhileNotConnected(t *testing.T) {
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	off := true
	unmet := logsum.NewUnmet(func() bool { return off }, logger, slog.LevelDebug, "not connected", time.Hour)
	r := New(Config{Tunnel: []Exchanger{failing{}}, Logger: logger, Unmet: unmet})
	for i, name := range []string{"a.example", "b.example", "a.example"} {
		r.Exchange(context.Background(), query(t, uint16(i), name, dnsmessage.TypeA, 1232), true)
	}
	unmet.Say()
	if text := log.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, `msg="not connected" names=2 destinations=0 ports=none`) {
		t.Errorf("the log says:\n%s", text)
	}
	off = false
	if r.Exchange(context.Background(), query(t, 9, "c.example", dnsmessage.TypeA, 1232), true); strings.Count(log.String(), "a name was not resolved") != 1 {
		t.Errorf("one not resolved while connected is not said:\n%s", log.String())
	}
}

// A name not resolved again and again is said so once a while, with how
// often it was not since.
func TestNotResolvedSaidOnce(t *testing.T) {
	var log bytes.Buffer
	r := New(Config{Tunnel: []Exchanger{failing{}}, Logger: slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	for i := range 4 {
		r.Exchange(context.Background(), query(t, uint16(i), "blocked.example", dnsmessage.TypeA, 1232), true)
	}
	if n := strings.Count(log.String(), "a name was not resolved"); n != 1 {
		t.Errorf("said %d times:\n%s", n, log.String())
	}
	r.unresolved.Flush()
	if n := strings.Count(log.String(), "more=3"); n != 1 {
		t.Errorf("the others were not said as one line with how many:\n%s", log.String())
	}
}
