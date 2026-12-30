// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/wire"
)

// Keeper holds, for as long as the engine is connected, what the stages of
// its chains have together: the session several chains to the same server
// carry over their ways, and which outlives each of them. It closes what
// it holds when the engine stops. A nil Keeper holds nothing.
type Keeper struct {
	mu     sync.Mutex
	held   map[string]io.Closer
	closed bool
}

// NewKeeper returns an empty keeper.
func NewKeeper() *Keeper { return &Keeper{held: map[string]io.Closer{}} }

// Get returns what is held under key, made by make if nothing is. On a
// closed keeper, what make makes is closed at once (and still returned).
func (k *Keeper) Get(key string, make func() io.Closer) io.Closer {
	k.mu.Lock()
	defer k.mu.Unlock()
	if v := k.held[key]; v != nil {
		return v
	}
	v := make()
	if k.closed {
		v.Close()
		return v
	}
	k.held[key] = v
	return v
}

// Close closes everything held, and whatever is made later.
func (k *Keeper) Close() error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	k.closed = true
	all := k.held
	k.held = map[string]io.Closer{}
	k.mu.Unlock()
	// Side by side: a session says goodbye as it ends.
	var closing sync.WaitGroup
	for _, v := range all {
		closing.Go(func() { v.Close() })
	}
	closing.Wait()
	return nil
}

// Inheritor is implemented by stages whose session outlives their chain.
// The engine calls Inherit on the stages of the chain it has chosen,
// before it carries anything over it: from then on, when the last chain
// that carries the session is closed, the session waits a while for the
// chain that takes over, instead of ending.
type Inheritor interface {
	Inherit(ctx context.Context)
}

// Standing is implemented by stages that carry a session other stages may
// carry too: Standing reports whether the stage's own way is up. A chain
// whose way is down while its session goes on over another's is replaced
// by that other.
type Standing interface {
	Standing() bool
	// Shares reports whether the stage's session is one other stages'
	// ways can carry too.
	Shares() bool
}

// Timed is implemented by stages that know how soon their way to the
// server answers: RTT is the least round trip of late, 0 while not known.
type Timed interface {
	RTT() time.Duration
}

// Troubler is implemented by stages that can tell, before anything is
// dialled through them, that the way below them was lost and could not
// be made again at once: a session waiting for its way to come back.
type Troubler interface {
	Trouble() <-chan struct{}
}

// Hearing is implemented by stages that carry a session over ways of their
// own, which can say how those ways answer: the engine tells a way a network
// stops from a network that stalls by it.
type Hearing interface {
	// Silence is how long every way of the stage's session has owed an
	// answer and had none: 0 while one of them answers, or nothing is
	// owed, or the session has no way.
	Silence() time.Duration
	// Heard is when a word last came on any way of the session.
	Heard() time.Time
	// Own is the stage's own way in its session, ok false while it has
	// none.
	Own() (w OwnWay, ok bool)
}

// OwnWay is a stage's own way, as Hearing.Own tells it.
type OwnWay struct {
	// Addr is where it reached; zero where the stage cannot tell.
	Addr netip.Addr
	// Made is when it was made, Heard when a word last came on it; Begun, when its making was
	// begun, zero where the stage cannot tell.
	Made, Heard, Begun time.Time
	// Silent is how long it has owed an answer and had none: 0 while it
	// owes nothing.
	Silent time.Duration
	// Received is how many bytes have come on it from the far end; Taken, how
	// many of the session's that went on it the far end is known to have.
	Received, Taken uint64
	// Carried is how many went and came on it, those of what frames them too.
	Carried uint64
	// Idle is WayNews.Idle, where an answer is due on it.
	Idle time.Duration
	// Count is what went and came on it, on the wire; zero where that is
	// not known.
	Count wire.Count
	// Shown is the name a decoy showed on it (Shows).
	Shown string
	// Short is WayNews.Short.
	Short *ShortWay
}

// ShortWay is how a way fares that is made of many short connections, where the network
// stops each after a few packets (package short).
type ShortWay struct {
	// Made is how many there were; Late, on how many something did not come in time, and
	// Stopped, how many of those the network had stopped.
	Made, Late, Stopped int
	// Packets is after how many packets the network stops one, as far as is known; Setup,
	// how many making one takes; and Share, how many bytes each is to carry.
	Packets, Setup, Share int
	// Tickets is how many went on with an earlier one's TLS session; and Begun, how many
	// connections over TCP were begun for them, those among them that came to nothing.
	Tickets, Begun int
}

// User is implemented by stages that are told when their chain becomes the one in use
// (Env.Beside).
type User interface {
	InUse()
}

// Taker is implemented by stages that carry a session: Taken is how many of its
// bytes the far end has said it has. While that grows the session carries,
// though nothing comes.
type Taker interface {
	Taken() uint64
}

// Mover is implemented by stages whose own way can go on over another of its
// server's ports: Moving reports whether the way is silent, an answer being due
// on it, and those ports are being tried one after another. Until they were, it
// is not known whether the way is stopped.
type Mover interface {
	Moving() bool
}

// ProofSize is how many bytes a way must bring over its one connection to
// be taken for one that carries: a network that stops a connection after
// its first packets, ten or a few dozen, has stopped it by then.
const ProofSize = 64 << 10

// ShortProofSize is as much for a way over short connections, the first there: more than one
// or two of them carry, so that it is seen whether the network lets them do.
const ShortProofSize = 24 << 10

// ProofMost is the most a way is filled with: where one that brought ProofSize
// was stopped soon after, those made next on the network are to bring more
// before they are taken (Env.ProveSize).
const ProofMost = 4 * ProofSize

// Prover is implemented by stages whose own way is filled when it is made
// (Env.Prove), by its server, or, to WARP, by one that is asked through it: Proof
// says how that goes; ok false where it was not asked for, the server not knowing
// how, or the way being over DNS.
type Prover interface {
	Proof() (p Proof, ok bool)
}

// BehindTimes is how many times as long as the way in use takes to answer now
// another kept beside it may be silent.
const BehindTimes = 8

// Proof is how the filling of a way goes.
type Proof struct {
	// Asked is how many bytes were asked for, Came how many came.
	Asked, Came uint64
	// Made is when the way was made, Heard when a word last came on it, Begun
	// when its making was; RTT how soon it answers.
	Made, Heard, Begun time.Time
	RTT                time.Duration
	// Behind is how long what goes on it may wait behind what the way in use has
	// on the line: only one silent for BehindTimes as long is stopped.
	Behind time.Duration
	// Due: an answer is owed on it now, of a stage that is no Hearing.
	Due bool
	// Gone: the way was lost meanwhile.
	Gone  bool
	Count wire.Count
}

// Freshener is implemented by stages that can make the connection of their
// way anew, the session going on over the new one: Fresh begins it, and
// returns false where it cannot.
type Freshener interface {
	Fresh() bool
}

// Quieter is implemented by stages that make their way again when it is
// lost: Quiet(true) has them make it no more, the engine leaving them, or
// trying a way beside them; Quiet(false), again.
type Quieter interface {
	Quiet(on bool)
}

// Laned is implemented by stages that carry their session over several
// connections (Env.Lanes): SetLanes asks for n of them from now on, the
// new ones opened beside the first.
type Laned interface {
	SetLanes(n int)
}
