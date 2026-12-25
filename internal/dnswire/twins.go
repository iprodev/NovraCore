// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"container/list"
	"hash/maphash"
	"strings"
	"sync"
	"time"
)

// On a lossy line a client may send a query twice at once, through the
// resolvers of two services: its twin. The two carry the same name, so the
// server knows the second, and gives both the same answer, whichever of
// them reaches the client first. Without this the second would take
// downstream packets of its own, and, coming while the first waits for
// data, would end that wait with an empty answer.
//
// A copy of a query that comes while it waits waits beside it: a twin, or
// a resolver asking again. A client marks the queries that may have a twin
// (profile.go), and their answers are kept, for a twin that comes after
// its pair was answered: within the memory allowed in all and for each
// client, the oldest going first. A twin whose pair's answer is not kept
// is answered as any query.
//
// A twin asked in a record type with less room than its pair's answer
// (its resolver asks in another type) gets the packets of that answer that
// fit, in order. If none fits, it goes on as a query of its own and waits
// for data that fits it: an empty answer would tell the client that the
// server has nothing waiting, and it would drop the polls it owes.

const (
	// defaultTwinKeep is how long an answer is kept for a twin: longer
	// than the slowest round trip of a line over DNS (one tester's took
	// up to 6 s).
	defaultTwinKeep = 15 * time.Second
	// defaultTwinMemory and defaultTwinMemoryPerClient are what kept
	// answers may take in all and for one client.
	defaultTwinMemory          = 64 << 20
	defaultTwinMemoryPerClient = 4 << 20
	// keptCost is what an answer kept is counted as beyond its payload:
	// its entry, its key, its place in the lists.
	keptCost = 96
)

// twinVerdict is what is done with a query that arrives.
type twinVerdict int

const (
	twinFresh  twinVerdict = iota // a query of its own: as any
	twinJoined                    // its pair waits: it is answered with it
	twinKept                      // its pair was answered, and that kept
)

// twinPair is a query waiting for its answer, and the copies of it that
// came meanwhile.
type twinPair struct {
	waiters []pendingResponse
}

// keptAnswer is the answer given to a query marked as one that may have
// a twin, kept for the twin.
type keptAnswer struct {
	key      uint64
	client   ClientID
	payload  []byte
	at       time.Time
	size     int64
	all, own *list.Element
}

// keptClient is what is kept of one client.
type keptClient struct {
	used  int64
	order list.List // *keptAnswer, oldest first
}

// twins is a server's record of the queries waiting and the answers kept.
type twins struct {
	keep        time.Duration
	max, maxPer int64
	seed        maphash.Seed

	mu      sync.Mutex
	waiting map[uint64]*twinPair
	kept    map[uint64]*keptAnswer
	order   list.List // *keptAnswer, oldest first
	clients map[ClientID]*keptClient
	used    int64
}

func newTwins(keep time.Duration, max, maxPer int64) *twins {
	if keep <= 0 {
		keep = defaultTwinKeep
	}
	if max <= 0 {
		max = defaultTwinMemory
	}
	if maxPer <= 0 {
		maxPer = defaultTwinMemoryPerClient
	}
	return &twins{
		keep: keep, max: max, maxPer: min(maxPer, max), seed: maphash.MakeSeed(),
		waiting: map[uint64]*twinPair{}, kept: map[uint64]*keptAnswer{}, clients: map[ClientID]*keptClient{},
	}
}

// key is what a query is known by: what its name has before the zone, which a
// twin shares, under another zone too, and no other query does (each carries a
// nonce of its own, profile.go), in any case of letters, as resolvers may
// change it.
func (t *twins) key(prefix string) uint64 { return maphash.String(t.seed, strings.ToLower(prefix)) }

// arrive takes note of query p. For twinKept it returns the answer kept.
func (t *twins) arrive(p pendingResponse, now time.Time) (twinVerdict, []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if pair, ok := t.waiting[p.key]; ok {
		pair.waiters = append(pair.waiters, p)
		return twinJoined, nil
	}
	if k, ok := t.kept[p.key]; ok && now.Sub(k.at) < t.keep {
		return twinKept, k.payload
	}
	t.waiting[p.key] = &twinPair{}
	return twinFresh, nil
}

// answered takes note that query p was answered with payload, keeps that
// if p may have a twin, and returns the copies of p that waited for it,
// to be given the same.
func (t *twins) answered(p pendingResponse, payload []byte, now time.Time) []pendingResponse {
	t.mu.Lock()
	defer t.mu.Unlock()
	var waiters []pendingResponse
	if pair, ok := t.waiting[p.key]; ok {
		waiters = pair.waiters
		delete(t.waiting, p.key)
	}
	if !p.twin {
		return waiters
	}
	t.expireLocked(now)
	if old, ok := t.kept[p.key]; ok {
		t.removeLocked(old) // answered again, as a late twin is
	}
	c := t.clients[p.id]
	if c == nil {
		c = &keptClient{}
		t.clients[p.id] = c
	}
	k := &keptAnswer{key: p.key, client: p.id, payload: payload, at: now, size: keptCost + int64(len(payload))}
	for c.used+k.size > t.maxPer && c.order.Len() > 0 {
		t.removeLocked(c.order.Front().Value.(*keptAnswer))
	}
	for t.used+k.size > t.max && t.order.Len() > 0 {
		t.removeLocked(t.order.Front().Value.(*keptAnswer))
	}
	k.all, k.own = t.order.PushBack(k), c.order.PushBack(k)
	t.kept[p.key] = k
	t.used += k.size
	c.used += k.size
	return waiters
}

// expire forgets the answers kept longer than keep, and the clients with
// nothing kept.
func (t *twins) expire(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expireLocked(now)
	for id, c := range t.clients {
		if c.order.Len() == 0 {
			delete(t.clients, id)
		}
	}
}

func (t *twins) expireLocked(now time.Time) {
	for t.order.Len() > 0 {
		k := t.order.Front().Value.(*keptAnswer)
		if now.Sub(k.at) < t.keep {
			return
		}
		t.removeLocked(k)
	}
}

func (t *twins) removeLocked(k *keptAnswer) {
	t.order.Remove(k.all)
	if c, ok := t.clients[k.client]; ok {
		c.order.Remove(k.own)
		c.used -= k.size
	}
	delete(t.kept, k.key)
	t.used -= k.size
}

// usage is the memory kept answers take, in all and for client id.
func (t *twins) usage(id ClientID) (all, client int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c, ok := t.clients[id]; ok {
		client = c.used
	}
	return t.used, client
}
