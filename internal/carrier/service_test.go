// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/resolverlists"
)

// TestServicesOf: a service is the operator, not the address: Google's
// addresses and names are Google in every form, as are Cloudflare's and
// Quad9's; the network's own resolvers and those at private addresses are
// one service; any other is one of its own, by its address.
func TestServicesOf(t *testing.T) {
	system := SystemSet([]string{"217.218.127.127:53"})
	for resolver, want := range map[string]string{
		"8.8.8.8":                  "google",
		"tcp://8.8.4.4":            "google",
		"tls://dns.google#8.8.8.8": "google",
		"https://dns.google/dns-query#142.250.185.14": "google",
		"[2001:4860:4860::8888]:53":                   "google",
		"1.1.1.1":                                     "cloudflare",
		"tcp://1.0.0.1":                               "cloudflare",
		"https://cloudflare-dns.com/dns-query#104.16.248.249": "cloudflare",
		"9.9.9.9":                     "quad9",
		"149.112.112.112":             "quad9",
		"tls://dns.quad9.net#9.9.9.9": "quad9",
		"192.168.1.1":                 LocalService,
		"10.0.0.1":                    LocalService,
		"100.64.0.1":                  LocalService,
		"tcp://192.168.1.1":           LocalService,
		"217.218.127.127":             LocalService,
		"203.0.113.5":                 "203.0.113.5",
		"tcp://203.0.113.5":           "203.0.113.5",
		"https://dns.example/dns-query#203.0.113.5": "203.0.113.5",
		"127.0.0.1:5353":       "127.0.0.1:5353",
		"tcp://127.0.0.1:5353": "127.0.0.1:5353",
	} {
		e, err := ParseResolver(resolver)
		if err != nil {
			t.Fatal(err)
		}
		if got := ServiceOf(e, system); got != want {
			t.Errorf("%s: service %q, want %q", resolver, got, want)
		}
	}
	e, _ := ParseResolver("217.218.127.127")
	if got := ServiceOf(e, nil); got != "217.218.127.127" {
		t.Errorf("an operator's resolver, the system not told: %q", got)
	}
}

// TestOneBudgetForAService: a resolver's UDP and TCP are one service, and
// share its budget.
func TestOneBudgetForAService(t *testing.T) {
	udp := newFakeResolver(t, 0)
	ln, err := net.Listen("tcp", udp.conn.LocalAddr().String())
	if err != nil {
		t.Skip("the port is taken over TCP:", err)
	}
	defer ln.Close()
	var overTCP atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var size [2]byte
					if _, err := ioReadFull(c, size[:]); err != nil {
						return
					}
					msg := make([]byte, int(size[0])<<8|int(size[1]))
					if _, err := ioReadFull(c, msg); err != nil {
						return
					}
					overTCP.Add(1)
					resp := answer(msg, 0)
					c.Write(append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...))
				}
			}()
		}
	}()
	tcp := Endpoint{Scheme: SchemeTCP, Addr: udp.addr().Addr}
	p := newPool([]Endpoint{udp.addr(), tcp}, poolConfig{fanout: 1, timeout: 300 * time.Millisecond, log: discardLogger()})
	defer p.Close()
	roomyTotal(p)
	if n := len(p.Services()); n != 1 {
		t.Fatalf("%d services", n)
	}
	var msgs [][]byte
	for i := 0; i < 3*startRate*bucket; i++ {
		msg, _ := query(t)
		msgs = append(msgs, msg)
	}
	go func() {
		for _, msg := range msgs {
			if _, err := p.WriteTo(msg, nil); err != nil {
				return
			}
		}
	}()
	time.Sleep(time.Second)
	if got := udp.seen.Load() + overTCP.Load(); got < startRate*bucket+startRate-8 || got > startRate*bucket+startRate+3 {
		t.Errorf("UDP and TCP of one service were sent %d queries in a second, want its budget of %d, and %d seconds of it at once",
			got, startRate, bucket)
	}
}

// TestTheBudgetGrowsOnlyWhenItHoldsBack: a service starts at startRate,
// grows by growBy each growEvery in which it held queries back, and only
// then, up to maxRate, or to half the rate it was banned at here; none
// grows while another of the pool's is banned.
func TestTheBudgetGrowsOnlyWhenItHoldsBack(t *testing.T) {
	t0 := time.Now()
	s := newService("x")
	spend := func(at time.Time, n int) {
		for i := 0; i < n; i++ {
			s.allow(at, 0)
		}
	}
	s.grow(t0, false, growEvery)
	spend(t0, startRate*bucket) // all of it, nothing held back
	s.grow(t0.Add(growEvery), false, growEvery)
	if s.limit != startRate {
		t.Fatalf("grew to %v without holding anything back", s.limit)
	}
	at := t0.Add(growEvery)
	for i := 1; i <= 12; i++ {
		spend(at, 2*maxRate*bucket)
		at = at.Add(growEvery)
		s.grow(at, false, growEvery)
	}
	if s.limit != maxRate {
		t.Errorf("after 12 windows held back: %v a second, want %v", s.limit, maxRate)
	}

	held := newService("y")
	held.grow(t0, false, growEvery)
	for i := 0; i <= startRate*bucket; i++ {
		held.allow(t0, 0)
	}
	held.grow(t0.Add(growEvery), true, growEvery)
	if held.limit != startRate {
		t.Errorf("grew to %v while another service was banned", held.limit)
	}

	banned := newService("z")
	banned.remember(14, t0.Add(-time.Hour), t0)
	if banned.limit != 7 {
		t.Errorf("banned at 14 a second here an hour ago: starts at %v, want 7", banned.limit)
	}
	banned.grow(t0, false, growEvery)
	at = t0
	for i := 0; i < 10; i++ {
		for j := 0; j < 100; j++ {
			banned.allow(at, 0)
		}
		at = at.Add(growEvery)
		banned.grow(at, false, growEvery)
	}
	if banned.limit != 7 {
		t.Errorf("grew to %v, past half the rate it was banned at", banned.limit)
	}
	old := newService("w")
	old.remember(4, t0.Add(-BanStale-time.Hour), t0)
	if old.limit != startRate || old.ceiling != 0 {
		t.Errorf("a ban older than %v still holds it at %v", BanStale, old.limit)
	}
}

// TestAQuietServiceIsNotBanned: a service is banned only when it has
// answered nothing for banSilence and banAfter queries in a row went
// unanswered: one asked little is not, however long its silence.
func TestAQuietServiceIsNotBanned(t *testing.T) {
	t0 := time.Now()
	s := newService("x")
	s.answered(t0, 10*time.Millisecond)
	at := t0
	for i := 0; i < banAfter-1; i++ {
		at = at.Add(10 * time.Second)
		s.sent(at)
		s.missed(at, at.Add(time.Second), leaves)
	}
	if _, ok := s.mayBan(at.Add(time.Minute), banSilence); ok {
		t.Fatalf("banned after %d unanswered over %v", banAfter-1, at.Add(time.Minute).Sub(t0))
	}
	s.sent(at)
	s.missed(at, at.Add(time.Second), leaves)
	if _, ok := s.mayBan(at.Add(time.Second), banSilence); !ok {
		t.Errorf("not banned after %d unanswered in a row and %v of silence", banAfter, at.Sub(t0))
	}

	// Many unanswered, but in less than banSilence: not yet.
	q := newService("q")
	q.answered(t0, 10*time.Millisecond)
	for i := 0; i < 20; i++ {
		at := t0.Add(time.Duration(i) * 100 * time.Millisecond)
		q.sent(at)
		q.missed(at, at.Add(500*time.Millisecond), leaves)
	}
	if _, ok := q.mayBan(t0.Add(3*time.Second), banSilence); ok {
		t.Error("banned after 3 s of silence")
	}
}

// banningResolver answers queries, as a public resolver does, unless it
// is silent; it bans a sender that asks it more than banAbove queries in a
// second, for banFor after the last of them.
type banningResolver struct {
	conn     *net.UDPConn
	banAbove int
	banFor   time.Duration
	silent   atomic.Bool

	mu         sync.Mutex
	recent     []time.Time
	bannedTill time.Time
	bans       int
	answered   int
}

func newBanningResolver(t *testing.T, banAbove int, banFor time.Duration) *banningResolver {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &banningResolver{conn: c, banAbove: banAbove, banFor: banFor}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			if r.silent.Load() {
				continue
			}
			now := time.Now()
			r.mu.Lock()
			kept := r.recent[:0]
			for _, at := range r.recent {
				if now.Sub(at) < time.Second {
					kept = append(kept, at)
				}
			}
			r.recent = append(kept, now)
			if r.banAbove > 0 && len(r.recent) > r.banAbove {
				if !now.Before(r.bannedTill) {
					r.bans++
				}
				r.bannedTill = now.Add(r.banFor)
			}
			banned := now.Before(r.bannedTill)
			if !banned {
				r.answered++
			}
			r.mu.Unlock()
			if banned {
				continue
			}
			if resp := answer(buf[:n], 0); resp != nil {
				c.WriteTo(resp, from)
			}
		}
	}()
	return r
}

func (r *banningResolver) addr() Endpoint {
	return Endpoint{Scheme: SchemeUDP, Addr: r.conn.LocalAddr().(*net.UDPAddr).AddrPort()}
}

func (r *banningResolver) counts() (bans, answered int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bans, r.answered
}

// TestABanIsBackedAwayFrom: a service that bans the device for asking too
// much is left alone, its share not handed to the others, asked once when
// its leave is over, and from then on held under half the rate it was
// banned at. Its budget starts high, so the rate noted at a first ban can
// be far above the limit it keeps, and half of it still too much: a second
// ban is then noted lower, and there it stops. Each ban is said in one
// line. The other service is not banned, and answers throughout.
func TestABanIsBackedAwayFrom(t *testing.T) {
	steady := newBanningResolver(t, 0, 0)
	strict := newBanningResolver(t, 12, 2*time.Second)
	logs := &logBuffer{}
	p := newPool([]Endpoint{steady.addr(), strict.addr()}, poolConfig{fanout: 1, timeout: 300 * time.Millisecond,
		log: slog.New(slog.NewTextHandler(logs, nil))})
	p.banSilence = time.Second
	p.leaves = []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}
	p.growEvery = 200 * time.Millisecond
	p.minBackoff, p.maxBackoff = 300*time.Millisecond, 600*time.Millisecond
	// Each asked often enough, whatever its score, to be seen asked once
	// back: what is looked at is the ban.
	p.explore = 4
	defer p.Close()

	var answers atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, _, err := p.ReadFrom(buf); err != nil {
				return
			}
			answers.Add(1)
		}
	}()
	service := func(e Endpoint) ServiceStats {
		for _, s := range p.Services() {
			if s.Name == ServiceOf(e, nil) {
				return s
			}
		}
		return ServiceStats{}
	}
	ask := func() {
		msg, _ := query(t)
		p.WriteTo(msg, nil)
		time.Sleep(25 * time.Millisecond) // 40 a second offered
	}
	var steadyRateWhileBanned float64
	sawBan := false
	start := time.Now()
	for time.Since(start) < 14*time.Second {
		ask()
		if s := service(strict.addr()); s.Banned {
			if !sawBan {
				steadyRateWhileBanned = service(steady.addr()).Rate
			}
			sawBan = true
			if r := service(steady.addr()).Rate; r > steadyRateWhileBanned {
				t.Fatalf("the other service grew from %.1f to %.1f a second while one was banned", steadyRateWhileBanned, r)
			}
		}
	}
	bans, _ := strict.counts()
	if !sawBan {
		t.Fatalf("the service that bans was never left alone (it banned the device %d times)", bans)
	}
	if bans < 1 || bans > 2 {
		t.Errorf("the device was banned %d times; once, or twice when half the first rate was still too much", bans)
	}
	// Back once its leave is over, under half the rate it was banned at.
	s := service(strict.addr())
	for deadline := time.Now().Add(8 * time.Second); s.Banned && time.Now().Before(deadline); {
		ask()
		s = service(strict.addr())
	}
	if s.Banned || s.BanRate <= 0 || s.Rate > s.BanRate/2+0.01 {
		t.Errorf("at the end: %+v; want back, under half the rate it was banned at", s)
	}
	_, before := strict.counts()
	time.Sleep(500 * time.Millisecond)
	for i := 0; i < 40; i++ {
		ask()
	}
	if after, answered := strict.counts(); answered <= before {
		t.Error("the service that banned is not asked again once back")
	} else if after > 2 {
		t.Errorf("the device was banned %d times; it should have stopped at the second", after)
	}
	// Each ban is said in one line: the service, the rate it was asked at,
	// its budget then, and how many others answered meanwhile.
	var lines []string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "banned, as it looks") {
			lines = append(lines, l)
		}
	}
	field := func(l, key string) string {
		m := regexp.MustCompile(` ` + key + `=(\S+)`).FindStringSubmatch(l)
		if m == nil {
			return ""
		}
		return m[1]
	}
	if len(lines) < 1 || len(lines) > 2 {
		t.Errorf("%d lines say a ban, want 1 or 2:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	var rates []float64
	for i, l := range lines {
		rate, _ := strconv.ParseFloat(field(l, "rate"), 64)
		budget, _ := strconv.ParseFloat(field(l, "budget"), 64)
		if field(l, "service") != ServiceOf(strict.addr(), nil) || rate <= 0 || budget <= 0 || i == 0 && budget < startRate ||
			field(l, "others_answering") != "1" {
			t.Errorf("ban %d's line: %s", i+1, l)
		}
		rates = append(rates, min(rate, budget))
	}
	if len(rates) == 2 && rates[1] >= rates[0] {
		t.Errorf("banned again at %.1f a second, after a first ban at %.1f", rates[1], rates[0])
	}
	if st := service(steady.addr()); st.Banned || st.BanRate != 0 {
		t.Errorf("the other service: %+v", st)
	}
	if answers.Load() == 0 {
		t.Error("no answers")
	}
}

// TestNoBanWhenAllAreSilent: when every service goes silent at once, it is
// the line: none is banned, no resolver set aside, and when they answer
// again they are all used as before.
func TestNoBanWhenAllAreSilent(t *testing.T) {
	a, b, c := newBanningResolver(t, 0, 0), newBanningResolver(t, 0, 0), newBanningResolver(t, 0, 0)
	p := newPool([]Endpoint{a.addr(), b.addr(), c.addr()}, poolConfig{fanout: 1, timeout: 5 * time.Second, rate: 1000, log: discardLogger()})
	p.banSilence, p.asideAfter = 2*time.Second, time.Second
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		buf := make([]byte, 4096)
		for ctx.Err() == nil {
			p.SetReadDeadline(time.Now().Add(time.Second))
			p.ReadFrom(buf)
		}
	}()
	ask := func(d time.Duration) {
		for end := time.Now().Add(d); time.Now().Before(end); {
			msg, _ := query(t)
			p.WriteTo(msg, nil)
			time.Sleep(20 * time.Millisecond)
		}
	}
	ask(time.Second)
	for _, r := range []*banningResolver{a, b, c} {
		r.silent.Store(true)
	}
	ask(10 * time.Second)
	for _, r := range []*banningResolver{a, b, c} {
		r.silent.Store(false)
	}
	ask(6 * time.Second) // what was sent in the silence times out
	for _, st := range p.Stats() {
		if !st.Alive || st.Banned {
			t.Errorf("%s after the line came back: alive %v, banned %v", st.Endpoint, st.Alive, st.Banned)
		}
	}
	for _, r := range p.list() {
		r.mu.Lock()
		failures := r.failures
		r.mu.Unlock()
		if failures > 0 {
			t.Errorf("%s: %d failures counted for the silence of the line", r.endpoint, failures)
		}
	}
}

// TestNoBanAsASlowLineGoesSilent: on a line with round trips of 3 s, the
// line is seen to stall only after 9 s of silence; a service whose own
// silence began a few seconds before the line's reaches the 10 s of a ban
// before that. It is not banned: the service that answered did so before
// the line went silent, and does not now. While the other answers, it is.
func TestNoBanAsASlowLineGoesSilent(t *testing.T) {
	for _, answering := range []bool{false, true} {
		a, b := newFakeResolver(t, 0), newFakeResolver(t, 0)
		p := newPool([]Endpoint{a.addr(), b.addr()}, poolConfig{fanout: 1, timeout: 5 * time.Second, log: discardLogger()})
		ra, rb := p.list()[0], p.list()[1]
		t0 := time.Now().Add(time.Hour) // the line goes silent
		lastA := t0
		if answering {
			lastA = t0.Add(6 * time.Second) // the line did not: A answers on
		}
		set := func(r *resolver, last, quiet time.Time, unanswered int) {
			r.svc.mu.Lock()
			defer r.svc.mu.Unlock()
			r.svc.srtt = 3 * time.Second
			r.svc.lastAnswer, r.svc.lastSent = last, t0.Add(6*time.Second)
			r.svc.quietFrom, r.svc.silentFrom, r.svc.unanswered = quiet, quiet, unanswered
		}
		set(ra, lastA, lastA, 0)
		set(rb, t0.Add(-4*time.Second), t0.Add(-4*time.Second), 20)
		now := t0.Add(7 * time.Second) // B silent 11 s, A 7 s
		p.missed(rb, 0, nil, t0.Add(2*time.Second), now, false, errors.New("no answer"))
		rb.svc.mu.Lock()
		banned := !rb.svc.bannedUntil.IsZero()
		rb.svc.mu.Unlock()
		if banned != answering {
			t.Errorf("the other answering now %v: banned %v", answering, banned)
		}
		p.Close()
	}
}

// TestWhatABanLeavesForTheNetwork: a ban at a rate under rememberAtLeast,
// or one within a stall of the line, holds the service for as long as the
// carrier runs, and is not remembered for the network; one at a higher
// rate is.
func TestWhatABanLeavesForTheNetwork(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		rate float64
		keep bool
		want bool
	}{{30, true, true}, {8, true, false}, {30, false, false}} {
		set := newServiceSet(nil)
		s := set.get("google", now)
		// Asked at twice the rate for 20 s: the rate noted is the budget.
		start := now.Add(-20 * time.Second)
		for i := 0; i < int(tt.rate)*40; i++ {
			s.sent(start.Add(time.Duration(i) * time.Second / time.Duration(2*tt.rate)))
		}
		s.mu.Lock()
		s.limitThen = tt.rate
		s.mu.Unlock()
		b := s.ban(now, []time.Duration{5 * time.Minute}, tt.keep)
		if _, ok := set.bans(now)["google"]; ok != tt.want {
			t.Errorf("banned at %.0f (%.1f asked), within no stall %v: remembered %v, want %v", b.rate, b.asked, tt.keep, ok, tt.want)
		}
		if st := s.stats(now); st.Rate > max(minRate, b.rate/2) {
			t.Errorf("banned at %.0f: held at %.1f", b.rate, st.Rate)
		}
	}
	// A note of a low rate from before is not taken either.
	set := newServiceSet(map[string]BanNote{"google": {Rate: 6, At: now.Add(-time.Hour)}})
	if st := set.get("google", now).stats(now); st.BanRate != 0 {
		t.Errorf("a note of 6 a second taken: %+v", st)
	}
}

// TestRememberedBans: the rate a service was banned at is told by the
// pool, for the network to be remembered, and a pool told it holds the
// service under half of it.
func TestRememberedBans(t *testing.T) {
	r := newFakeResolver(t, 0)
	name := ServiceOf(r.addr(), nil)
	p := newPool([]Endpoint{r.addr()}, poolConfig{fanout: 1, timeout: time.Second, log: discardLogger(),
		bans: map[string]BanNote{name: {Rate: 10, At: time.Now().Add(-time.Hour)}}})
	defer p.Close()
	if s := p.Services()[0]; s.Rate != 5 || s.BanRate != 10 {
		t.Errorf("told it was banned at 10 a second: %+v", s)
	}
}

// TestPoolTriesTCPWhenUDPIsLossy: of one service's resolvers, UDP losing a
// third of its queries and TCP losing none, TCP is asked most.
func TestPoolTriesTCPWhenUDPIsLossy(t *testing.T) {
	// UDP, without its losses, would be the faster.
	udp := newFakeResolver(t, 10*time.Millisecond)
	udp.dropEvery.Store(3)
	tcp := newStreamResolver(t, nil, 15*time.Millisecond)
	// Twins off: on this lossy line they would go to the other one, and
	// this is about where queries go first.
	p := testPoolTwins([]Endpoint{udp.addr(), tcp.endpoint(SchemeTCP, "")}, 1, TwinsOff)
	p.explore = 4 // both known early
	defer p.Close()
	for i := 0; i < 150; i++ {
		roundTrip(t, p)
	}
	u, c := statsOf(p, udp.addr()), statsOf(p, tcp.endpoint(SchemeTCP, ""))
	if c.Sent <= 2*u.Sent {
		t.Errorf("TCP was sent %d queries, lossy UDP %d: TCP should be well ahead", c.Sent, u.Sent)
	}
}

// ioReadFull reads exactly len(b) bytes.
func ioReadFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// TestOneBudgetForTheLinksOfACarrier: two links a carrier opens at once
// (a way made again beside the one in use) ask a service as one sender,
// out of one budget, and know of its bans alike.
func TestOneBudgetForTheLinksOfACarrier(t *testing.T) {
	r := newFakeResolver(t, 0)
	d, err := NewDNS([]string{r.addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	a, err := d.OpenLink(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := d.OpenLink(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	roomyTotal(a.(*pool))
	var msgs [][]byte
	for i := 0; i < 4*startRate*bucket; i++ {
		msg, _ := query(t)
		msgs = append(msgs, msg)
	}
	half := len(msgs) / 2
	for i, link := range []net.PacketConn{a, b} {
		go func() {
			for _, msg := range msgs[i*half : (i+1)*half] {
				if _, err := link.WriteTo(msg, nil); err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(time.Second)
	if got := r.seen.Load(); got < startRate*bucket+startRate-8 || got > startRate*bucket+startRate+3 {
		t.Errorf("two links asked one service %d times in a second, want its one budget of %d", got, startRate)
	}
	svc := a.(*pool).list()[0].svc
	if b.(*pool).list()[0].svc != svc {
		t.Fatal("the links have services of their own")
	}
	svc.mu.Lock()
	svc.banRate, svc.bannedAt, svc.banKept = 12, time.Now(), true
	svc.mu.Unlock()
	if got := d.Bans()[ServiceOf(r.addr(), nil)]; !strings.HasPrefix(got, "12.0@") {
		t.Errorf("the carrier tells of the ban as %q", got)
	}
}

// logBuffer is a log kept in memory, written from many goroutines.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestDomesticOnlyWhenTheOthersDoNotAnswer: a resolver inside the country
// is asked nothing while two services outside answer; once they are
// silent, it is asked, with the budget any service has.
func TestDomesticOnlyWhenTheOthersDoNotAnswer(t *testing.T) {
	a, b, home := newBanningResolver(t, 0, 0), newBanningResolver(t, 0, 0), newBanningResolver(t, 0, 0)
	was := domesticOf
	domesticOf = func(e Endpoint, _ func(netip.Addr) bool) bool { return e == home.addr() }
	defer func() { domesticOf = was }()
	p := newPool([]Endpoint{a.addr(), b.addr(), home.addr()}, poolConfig{fanout: 1, timeout: 2 * time.Second, twins: TwinsOff, log: discardLogger()})
	p.banSilence, p.asideAfter = 2*time.Second, time.Second
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		buf := make([]byte, 4096)
		for ctx.Err() == nil {
			p.SetReadDeadline(time.Now().Add(time.Second))
			p.ReadFrom(buf)
		}
	}()
	ask := func(d time.Duration) {
		for end := time.Now().Add(d); time.Now().Before(end); {
			msg, _ := query(t)
			p.WriteTo(msg, nil)
			time.Sleep(10 * time.Millisecond)
		}
	}
	sentTo := func(e Endpoint) uint64 { return statsOf(p, e).Sent }
	ask(3 * time.Second)
	if n := sentTo(home.addr()); n != 0 {
		t.Fatalf("asked %d queries inside the country while two outside answer", n)
	}
	a.silent.Store(true)
	b.silent.Store(true)
	ask(4 * time.Second) // they fall silent for longer than banSilence
	before := sentTo(home.addr())
	ask(4 * time.Second)
	n := sentTo(home.addr()) - before
	if n == 0 {
		t.Fatal("nothing asked inside the country with none outside answering")
	}
	if n <= 4*modemRate+modemRate*bucket+1 {
		t.Errorf("%d queries inside the country in 4 s: no more than the %d a second it once was held to", n, modemRate)
	}
}

// TestWhatIsInsideTheCountry: the resolvers the system gives, and those
// of Iran's list, are inside the country; one at a private address the
// system does not give (a server on the same network) is not, nor is one
// outside.
func TestWhatIsInsideTheCountry(t *testing.T) {
	system := SystemSet([]string{"192.168.1.1:53", "100.64.0.1"})
	for resolver, want := range map[string]bool{
		"192.168.1.1":     true,
		"100.64.0.1":      true,
		"10.1.0.105":      false,
		"8.8.8.8":         false,
		"203.0.113.5":     false,
		"217.218.127.127": resolverlists.InIran(netip.MustParseAddr("217.218.127.127")),
	} {
		e, err := ParseResolver(resolver)
		if err != nil {
			t.Fatal(err)
		}
		if got := domesticOf(e, system); got != want {
			t.Errorf("%s: inside the country %v, want %v", resolver, got, want)
		}
	}
	if e, _ := ParseResolver("192.168.1.1"); domesticOf(e, nil) {
		t.Error("a private address, the system not told, is inside the country")
	}
}

// TestOneResolverInsideCarriesAsOneOutside: with every service outside cut
// and one resolver of Iran's list answering, the DNS way is asked as much
// as with one service outside answering: in a cut it is the way.
func TestOneResolverInsideCarriesAsOneOutside(t *testing.T) {
	answeredOver := func(p *pool, warm, d time.Duration) uint64 {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			buf := make([]byte, 4096)
			for ctx.Err() == nil {
				p.SetReadDeadline(time.Now().Add(time.Second))
				p.ReadFrom(buf)
			}
		}()
		answered := func() (n uint64) {
			for _, s := range p.Stats() {
				n += s.Answered
			}
			return n
		}
		ask := func(d time.Duration) {
			for end := time.Now().Add(d); time.Now().Before(end); {
				msg, _ := query(t)
				p.WriteTo(msg, nil)
				time.Sleep(5 * time.Millisecond)
			}
		}
		ask(warm)
		before := answered()
		ask(d)
		return answered() - before
	}

	out := newBanningResolver(t, 0, 0)
	p := newPool([]Endpoint{out.addr()}, poolConfig{fanout: 1, timeout: 2 * time.Second, twins: TwinsOff, log: discardLogger()})
	outside := answeredOver(p, 4*time.Second, 6*time.Second)
	p.Close()

	a, b, home := newBanningResolver(t, 0, 0), newBanningResolver(t, 0, 0), newBanningResolver(t, 0, 0)
	a.silent.Store(true)
	b.silent.Store(true)
	was := domesticOf
	domesticOf = func(e Endpoint, _ func(netip.Addr) bool) bool { return e == home.addr() }
	defer func() { domesticOf = was }()
	q := newPool([]Endpoint{a.addr(), b.addr(), home.addr()}, poolConfig{fanout: 1, timeout: 2 * time.Second, twins: TwinsOff, log: discardLogger()})
	q.banSilence, q.asideAfter = 2*time.Second, time.Second
	defer q.Close()
	inside := answeredOver(q, 4*time.Second, 6*time.Second)
	t.Logf("answered in 6 s: %d with one service outside, %d with one resolver inside and those outside cut", outside, inside)
	if float64(inside) < 0.8*float64(outside) {
		t.Errorf("one resolver inside answered %d in 6 s, one service outside %d", inside, outside)
	}
}

// TestTheModemStartsLow: a service with a resolver the system gives at a
// private address, the home's modem, starts at modemRate queries a second
// and grows from there as any other; one of the operator's, given by the
// system at an address outside, starts as any other.
func TestTheModemStartsLow(t *testing.T) {
	system := SystemSet([]string{"192.168.1.1", "217.218.155.155"})
	modem, _ := ParseResolver("192.168.1.1")
	operator, _ := ParseResolver("217.218.155.155")
	p := newPool([]Endpoint{modem}, poolConfig{fanout: 1, timeout: time.Second, twins: TwinsOff, log: discardLogger(), system: system})
	defer p.Close()
	svc := p.services.get(ServiceOf(modem, system), time.Now())
	svc.mu.Lock()
	limit := svc.limit
	svc.mu.Unlock()
	if limit != modemRate {
		t.Errorf("the modem's service starts at %v a second, want %v", limit, modemRate)
	}
	now := time.Now()
	svc.grow(now, false, time.Second)
	svc.mu.Lock()
	svc.held = 1
	svc.mu.Unlock()
	svc.grow(now.Add(2*time.Second), false, time.Second)
	svc.mu.Lock()
	limit = svc.limit
	svc.mu.Unlock()
	if limit <= modemRate {
		t.Errorf("the modem's service, holding queries back, did not grow: %v a second", limit)
	}
	q := newPool([]Endpoint{operator}, poolConfig{fanout: 1, timeout: time.Second, twins: TwinsOff, log: discardLogger(), system: system})
	defer q.Close()
	svc = q.services.get(ServiceOf(operator, system), time.Now())
	svc.mu.Lock()
	limit = svc.limit
	svc.mu.Unlock()
	if limit != startRate {
		t.Errorf("the operator's service starts at %v a second, want %v", limit, startRate)
	}
}

// roomyTotal has the budget of all of p's services together allow what
// any of them may ask: a test of a service's own budget, or of where its
// queries go, is not held to the total's.
func roomyTotal(p *pool) {
	t := p.services.total
	t.mu.Lock()
	defer t.mu.Unlock()
	t.limit = totalMax
	t.tokens = t.burstLocked()
	t.refilled = time.Now()
}
