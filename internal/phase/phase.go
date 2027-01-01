// SPDX-License-Identifier: AGPL-3.0-or-later

// Package phase notes when each step of connecting a way was done: the
// server's name looked up, the connection made, the handshake (TLS, QUIC,
// SSH, DTLS, Noise) done, the way up. The engine puts a Phases in the
// context it connects a way with; the stages mark what they do as they do
// it; the report a client sends its server says, for each way it tried,
// how far it got and how soon, so that where the time goes, and where a
// way that fails stops, can be seen by network.
package phase

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The steps, in the order a way goes through them; a way need not go
// through all (a name given as an address is not looked up, UDP makes no
// connection). Answer is the first byte of an answer to the hello, over
// TLS: a hello that a censor drops, or cuts, has none. Decoy is that another
// went ahead of the hello, which shows another name (package decoy).
const (
	Name      = "name"
	Connect   = "connect"
	Decoy     = "decoy"
	Answer    = "answer"
	Handshake = "handshake"
	Device    = "device" // WARP's API was asked about the device
	Up        = "up"
)

// Phases are the steps of connecting one way, each at the time it was
// first done, from the start.
type Phases struct {
	start time.Time
	above *Phases // told each step too (Branch)
	mu    sync.Mutex
	at    map[string]time.Duration
	moved time.Duration // when something was last done (Still)
	// heard is who answered of whom no step says so (Heard), and heardAt when somebody last
	// did; ask are what else tells who did, and when (Listen).
	heard   Whom
	heardAt time.Duration
	ask     []func() (Whom, time.Time)
}

// Whom is who answered, the furthest of those that did.
type Whom int

const (
	Nobody Whom = iota
	// Inside is a resolver inside the country the device is in, which said something of its
	// own, and not what the far end says.
	Inside
	// Outside is any other: the far end, or whom it is reached through.
	Outside
)

// New starts the clock of a way's steps.
func New() *Phases { return &Phases{start: time.Now(), at: map[string]time.Duration{}} }

type key struct{}

// With is ctx carrying p.
func With(ctx context.Context, p *Phases) context.Context {
	return context.WithValue(ctx, key{}, p)
}

// Of is the Phases ctx carries, nil for none.
func Of(ctx context.Context) *Phases {
	p, _ := ctx.Value(key{}).(*Phases)
	return p
}

// Branch is ctx carrying Phases of its own, which starts now, for one of
// several tries under way at once: what is marked in it is marked in what
// ctx carries too.
func Branch(ctx context.Context) (context.Context, *Phases) {
	p := New()
	p.above, _ = ctx.Value(key{}).(*Phases)
	p.above.moves()
	return With(ctx, p), p
}

// moves notes that something was done now.
func (p *Phases) moves() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.moved = time.Since(p.start)
	p.mu.Unlock()
}

// Moves notes that something is begun now, a connection after another that came to nothing, in
// the Phases ctx carries.
func Moves(ctx context.Context) {
	for p := Of(ctx); p != nil; p = p.above {
		p.moves()
	}
}

// Heard notes, in the Phases ctx carries, that who answered, of which no step says so
// (Answered).
func Heard(ctx context.Context, who Whom) {
	for p := Of(ctx); p != nil; p = p.above {
		p.mu.Lock()
		p.heard, p.heardAt = max(p.heard, who), time.Since(p.start)
		p.mu.Unlock()
	}
}

// Listen has Answered and Unheard of the Phases ctx carries ask heard, which says who answered
// so far, and when somebody last did, where it can tell that.
func Listen(ctx context.Context, heard func() (Whom, time.Time)) {
	for p := Of(ctx); p != nil; p = p.above {
		p.mu.Lock()
		p.ask = append(p.ask, heard)
		p.mu.Unlock()
	}
}

// Answered is who answered so far, if anybody did: a connection was made, or a packet came.
// That the name was found is no such thing: it may be known from before.
func (p *Phases) Answered() Whom {
	if p == nil {
		return Nobody
	}
	p.mu.Lock()
	who, ask := p.heard, slices.Clone(p.ask)
	for _, step := range []string{Connect, Answer, Handshake, Device, Up} {
		if _, done := p.at[step]; done {
			who = Outside
		}
	}
	p.mu.Unlock()
	for _, heard := range ask {
		one, _ := heard()
		who = max(who, one)
	}
	return who
}

// Unheard is for how long nobody answered, by what is noted of it (Heard, Listen): since the
// beginning, where nobody did.
func (p *Phases) Unheard() time.Duration {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	took, ask := time.Since(p.start)-p.heardAt, slices.Clone(p.ask)
	p.mu.Unlock()
	for _, heard := range ask {
		if _, at := heard(); !at.IsZero() {
			took = min(took, time.Since(at))
		}
	}
	return took
}

// Still is for how long nothing was done: no step, one that was done before too, as by another
// of several tries that are under way at once, and none of those begun.
func (p *Phases) Still() time.Duration {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Since(p.start) - p.moved
}

// Mark notes that step was done now, in the Phases ctx carries, if it was
// not before: a way that connects twice (lanes, a retry) is timed by its
// first.
func Mark(ctx context.Context, step string) {
	if ctx == nil {
		return
	}
	p, _ := ctx.Value(key{}).(*Phases)
	p.Mark(step)
}

// Mark notes that step was done now, if it was not before.
func (p *Phases) Mark(step string) {
	if p == nil {
		return
	}
	p.above.Mark(step)
	took := time.Since(p.start)
	p.mu.Lock()
	if _, done := p.at[step]; !done {
		p.at[step] = took
	}
	p.moved = took
	p.mu.Unlock()
}

// Done reports whether step was done.
func (p *Phases) Done(step string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, done := p.at[step]
	return done
}

// At is when step was done, from the start; 0, it was not.
func (p *Phases) At(step string) time.Duration {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.at[step]
}

// Milliseconds are the steps done and when, in milliseconds from the
// start (at least 1, so that a step done at once is not taken for one not
// done); nil if none.
func (p *Phases) Milliseconds() map[string]int {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.at) == 0 {
		return nil
	}
	out := make(map[string]int, len(p.at))
	for step, took := range p.at {
		out[step] = max(int(took.Milliseconds()), 1)
	}
	return out
}

// Took is how long ago the clock was started.
func (p *Phases) Took() time.Duration {
	if p == nil {
		return 0
	}
	return time.Since(p.start)
}

// String is the steps done and when, in order, for a log: "connect 85ms,
// answer 210ms"; "none" if none.
func (p *Phases) String() string {
	at := p.Milliseconds()
	var out []string
	for _, step := range []string{Name, Connect, Decoy, Answer, Handshake, Device, Up} {
		if ms, ok := at[step]; ok {
			out = append(out, step+" "+(time.Duration(ms)*time.Millisecond).String())
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

// Answering is conn, whose first byte read marks Answer in the Phases ctx
// carries; conn itself where ctx carries none.
func Answering(ctx context.Context, conn net.Conn) net.Conn {
	p, _ := ctx.Value(key{}).(*Phases)
	if p == nil {
		return conn
	}
	c := &answering{Conn: conn}
	c.p.Store(p)
	return c
}

type answering struct {
	net.Conn
	p atomic.Pointer[Phases] // nil once marked
}

func (c *answering) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.p.Load() != nil {
		c.p.Swap(nil).Mark(Answer)
	}
	return n, err
}
