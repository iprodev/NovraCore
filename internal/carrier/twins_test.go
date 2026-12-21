// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestTheLossCount: queries whose fate is known are counted by the second,
// and a window sees the last of them only.
func TestTheLossCount(t *testing.T) {
	var l lossTally
	t0 := time.Now().Truncate(time.Second)
	for i := 0; i < 20; i++ {
		l.add(t0, i%4 == 0) // 5 of 20 lost
	}
	for i := 0; i < 10; i++ {
		l.add(t0.Add(15*time.Second), i == 0) // 1 of 10
	}
	now := t0.Add(15 * time.Second)
	if known, lost := l.over(now, twinsOnWindow); known != 10 || lost != 1 {
		t.Errorf("over 10 s: %d known, %d lost; want 10 and 1", known, lost)
	}
	if known, lost := l.over(now, twinsOffWindow); known != 30 || lost != 6 {
		t.Errorf("over 30 s: %d known, %d lost; want 30 and 6", known, lost)
	}
	if known, _ := l.over(t0.Add(40*time.Second), twinsOffWindow); known != 10 {
		t.Errorf("25 s later, over 30 s: %d known; want the 10 of the last", known)
	}
	if known, _ := l.over(t0.Add(time.Hour), twinsOffWindow); known != 0 || l.count() != 30 {
		t.Errorf("an hour later: %d known, %d ever", known, l.count())
	}
}

// TestTwinsComeOnSoonAndGoOffLate: twins are on while a connection begins;
// then they come on when the last 10 s lost enough, go off when the last
// 30 s lost little, and stay as they are while there is too little to say.
func TestTwinsComeOnSoonAndGoOffLate(t *testing.T) {
	p := newPool([]Endpoint{newFakeResolver(t, 0).addr(), newFakeResolver(t, 0).addr()}, poolConfig{fanout: 1, timeout: time.Second, log: discardLogger()})
	defer p.Close()
	t0 := time.Now().Add(time.Hour).Truncate(time.Second) // past what the pool counts itself
	decide := func(at time.Time) bool {
		p.twinsDecide(at)
		return p.Twins()
	}
	if !decide(t0) {
		t.Fatal("off while the connection begins")
	}
	// Its first queries, all answered: on until there are twinsFirst.
	for i := 0; i < twinsFirst-1; i++ {
		p.loss.add(t0, false)
	}
	if !decide(t0) {
		t.Error("off before its loss is known")
	}
	p.loss.add(t0, false)
	// Known now, and nothing lost over 30 s: off.
	if decide(t0) {
		t.Error("still on with nothing lost")
	}
	// A few losses, too few to say anything: as it was.
	at := t0.Add(11 * time.Second)
	for i := 0; i < 5; i++ {
		p.loss.add(at, true)
	}
	if decide(at) {
		t.Error("on with 5 queries known in the last 10 s")
	}
	// Under a twentieth of the last 10 s lost: off still.
	at = t0.Add(25 * time.Second)
	for i := 0; i < 40; i++ {
		p.loss.add(at, i == 0) // 1 of 40
	}
	if decide(at) {
		t.Error("on with a fortieth of the last 10 s lost")
	}
	// A twentieth: on, soon.
	at = t0.Add(26 * time.Second)
	for i := 0; i < 40; i++ {
		p.loss.add(at, i < 3) // 4 of 80 over 10 s
	}
	if !decide(at) {
		t.Error("still off with a twentieth of the last 10 s lost")
	}
	// Over 30 s, between a fortieth and a twentieth lost: on still, late
	// off.
	at = t0.Add(42 * time.Second)
	for i := 0; i < 40; i++ {
		p.loss.add(at, false) // 4 of 120 over 30 s
	}
	if !decide(at) {
		t.Error("off with 4 of 120 lost over 30 s")
	}
	// Under a fortieth over 30 s: off.
	at = t0.Add(50 * time.Second)
	for i := 0; i < 100; i++ {
		p.loss.add(at, false) // 4 of 220
	}
	if decide(at) {
		t.Error("still on with 4 of 220 lost over 30 s")
	}
	// Too little over 30 s to say anything: off still, whatever it lost.
	at = t0.Add(100 * time.Second)
	for i := 0; i < 20; i++ {
		p.loss.add(at, true)
	}
	if decide(at) {
		t.Error("on with 20 queries known in the last 10 s")
	}
}

// TestATwinGoesToAnotherService: with twins on, a query goes to the
// resolver chosen and to one of another service; one of the same service
// is not taken.
func TestATwinGoesToAnotherService(t *testing.T) {
	a, b := newFakeResolver(t, 0), newFakeResolver(t, 0)
	p := newPool([]Endpoint{a.addr(), b.addr()}, poolConfig{fanout: 1, timeout: time.Second, log: discardLogger(), twins: TwinsAlways})
	defer p.Close()
	roomyTotal(p)
	for i := 0; i < 20; i++ {
		msg, _ := query(t)
		if _, err := p.WriteTo(msg, nil); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if a.seen.Load() != 20 || b.seen.Load() != 20 {
		t.Errorf("of 20 queries with twins, the resolvers of two services saw %d and %d; want 20 each", a.seen.Load(), b.seen.Load())
	}

	// One service only, at two of its addresses: no twin.
	c, d := newFakeResolver(t, 0), newFakeResolver(t, 0)
	one := newPool([]Endpoint{c.addr(), d.addr()}, poolConfig{fanout: 1, timeout: time.Second, log: discardLogger(), twins: TwinsAlways})
	defer one.Close()
	for _, r := range one.list() {
		r.svc = one.list()[0].svc
	}
	for i := 0; i < 20; i++ {
		msg, _ := query(t)
		one.WriteTo(msg, nil)
	}
	time.Sleep(300 * time.Millisecond)
	if n := c.seen.Load() + d.seen.Load(); n != 20 {
		t.Errorf("one service at two addresses was asked %d times for 20 queries", n)
	}
}

// TestATwinTakesOnlyWhatIsLeftOver: a twin takes nothing while a query
// waits for budget, nor the lower half of its service's bucket, and is no
// query held back: it makes no budget grow.
func TestATwinTakesOnlyWhatIsLeftOver(t *testing.T) {
	p := newPool([]Endpoint{newFakeResolver(t, 0).addr(), newFakeResolver(t, 0).addr()}, poolConfig{fanout: 1, timeout: time.Second, log: discardLogger(), twins: TwinsAlways})
	defer p.Close()
	first, other := p.list()[0], p.list()[1]
	now := time.Now()
	if p.pickTwin(first, dnsmessage.TypeTXT, dnsmessage.TypeTXT, nil, now) != other {
		t.Fatal("no twin with every bucket full")
	}
	p.waiting.Add(1)
	if twin := p.pickTwin(first, dnsmessage.TypeTXT, dnsmessage.TypeTXT, nil, now); twin != nil {
		t.Error("a twin while a query waits for budget")
	}
	p.waiting.Add(-1)
	other.svc.mu.Lock()
	half := other.svc.burstLocked(other.svc.limit) / 2
	other.svc.tokens, other.svc.refilled = half, now
	other.svc.mu.Unlock()
	if twin := p.pickTwin(first, dnsmessage.TypeTXT, dnsmessage.TypeTXT, nil, now); twin != nil {
		t.Error("a twin out of the lower half of a bucket")
	}
	other.svc.mu.Lock()
	held := other.svc.held
	other.svc.mu.Unlock()
	if held != 0 {
		t.Errorf("a twin not sent counted as %d queries held back", held)
	}
}

// TestATwinInTheSameTypeFirst: the twin goes to a service asking in the
// same record type when there is one, and to another type when not.
func TestATwinInTheSameTypeFirst(t *testing.T) {
	txt1, txt2, aaaa := newFakeResolver(t, 0), newFakeResolver(t, 0), newFakeResolver(t, 0)
	p := newPool([]Endpoint{txt1.addr(), txt2.addr(), aaaa.addr()}, poolConfig{fanout: 1, timeout: time.Second, log: discardLogger(), twins: TwinsAlways})
	defer p.Close()
	types := []dnsmessage.Type{dnsmessage.TypeTXT, dnsmessage.TypeAAAA, dnsmessage.TypeA}
	p.rmu.Lock()
	p.types = types
	p.rmu.Unlock()
	for _, r := range p.list() {
		r.mu.Lock()
		if r.endpoint == aaaa.addr() {
			r.rec = 1
		}
		r.mu.Unlock()
	}
	first := p.list()[0] // txt1
	now := time.Now()
	if twin := p.pickTwin(first, dnsmessage.TypeTXT, dnsmessage.TypeTXT, types, now); twin == nil || twin.endpoint != txt2.addr() {
		t.Errorf("the twin of a query in TXT went to %v; want the other in TXT", twin)
	}
	// The other in TXT has nothing left over: the one in AAAA then.
	txt2svc := p.list()[1].svc
	txt2svc.mu.Lock()
	txt2svc.tokens, txt2svc.refilled = 0, now
	txt2svc.mu.Unlock()
	if twin := p.pickTwin(first, dnsmessage.TypeTXT, dnsmessage.TypeTXT, types, now); twin == nil || twin.endpoint != aaaa.addr() {
		t.Errorf("with the other TXT one spent, the twin went to %v; want the one in AAAA", twin)
	}
}
