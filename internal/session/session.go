// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// Every way to a Novra server carries the same session: the Noise
// handshake (with the user's key when the link has one), then smux, whose
// streams the exits above use. What follows is that session, apart from
// what carries it.

// keys are what a client proves itself with.
type keys struct {
	server []byte
	user   []byte // nil: a link made before users existed
}

// parseKeys reads the server's public key and, if given, the user's
// private key from a stage's options.
func parseKeys(server, user string) (keys, error) {
	k, err := noise.ParseKey(server)
	if err != nil {
		return keys{}, fmt.Errorf("session: server_key: %w", err)
	}
	ks := keys{server: k}
	if user != "" {
		u, err := noise.ParseKey(user)
		if err != nil {
			return keys{}, fmt.Errorf("session: user_key: %w", err)
		}
		if _, err := noise.PublicKey(u); err != nil {
			return keys{}, fmt.Errorf("session: user_key: %w", err)
		}
		ks.user = u
	}
	return ks, nil
}

// secure runs the client's handshake over rw, and says what the server
// takes of what the client offers: sessions that can move and be carried
// by several ways (noise.Ways), and ways let go (noise.Leave). A client
// without a user key cannot ask.
func (k keys) secure(rw io.ReadWriteCloser) (*noise.Conn, noise.Features, error) {
	if k.user != nil {
		conn, agreed, err := noise.ClientFrom(rw, k.server, k.user, noise.Ways|noise.Leave, deviceName())
		if agreed&noise.Ways == 0 {
			agreed = 0
		}
		return conn, agreed, err
	}
	conn, err := noise.Client(rw, k.server)
	return conn, 0, err
}

// id names the server and the user, so that a session is taken up only
// by a way to the same server for the same user.
func (k keys) id() string {
	return hex.EncodeToString(k.server) + "/" + hex.EncodeToString(k.user)
}

// checkProtocol reads the "protocol" option links once carried. Only
// Novra's own is spoken; dnstt's no longer is.
func checkProtocol(p string) error {
	switch p {
	case "", "novra":
		return nil
	case "dnstt":
		return errors.New("session: the dnstt protocol is no longer spoken; ask the server for a new link")
	}
	return fmt.Errorf("session: unknown protocol %q", p)
}

// leg is a way's connection to the server, its handshake made.
type leg struct {
	conn   *noise.Conn
	raw    net.Conn // what the handshake ran over, for deadlines
	close  func()
	resume bool // the server keeps sessions that can move
	leaves bool // and lets their ways go when asked (noise.Leave)
}

// agreedOn sets what l's handshake agreed on, and returns l.
func (l *leg) agreedOn(agreed noise.Features) *leg {
	l.resume = agreed&noise.Ways != 0
	l.leaves = l.resume && agreed&noise.Leave != 0
	return l
}

// legConn is a leg as the stream a session runs over.
type legConn struct{ *leg }

func (l legConn) Read(p []byte) (int, error)  { return l.conn.Read(p) }
func (l legConn) Write(p []byte) (int, error) { return l.conn.Write(p) }
func (l legConn) Close() error                { l.close(); return nil }

// clientSession is one live session of a client.
type clientSession struct {
	mux   *smux.Session
	close func()

	// A session that can move: its durable connection and its name.
	d  *durable
	id [idSize]byte
}

// errNoWay is what a new stream fails with when its session has been
// without a way for longer than wayWait: what is open waits on, what is
// new no longer does, so that it is seen.
var errNoWay = errors.New("session: the ways to the server were lost; another is being looked for")

// wayWait is how long a new stream waits for a session's way to come back
// before it fails: a way that is made again in a moment (a network that
// changed, a connection cut) is not seen by what is opened meanwhile.
var wayWait = 8 * time.Second

// Close implements io.Closer.
func (cs *clientSession) Close() error {
	cs.close()
	return nil
}

func (cs *clientSession) dead() bool {
	return cs.mux.IsClosed() || (cs.d != nil && cs.d.isClosed())
}

// troubleAfter is how long a stage's way may be down before the engine is
// told (transport.Troubler).
var troubleAfter = 3 * time.Second

// shared is the session that the stages of one engine's chains to the same
// server, for the same user, have together: each carries it over its own
// way. It ends when the last of them lets it go, unless one of them was
// chosen by the engine; then it waits a while for a chain to take it up.
type shared struct {
	mu      sync.Mutex
	cs      *clientSession
	holders int
	serving bool
	waiting *time.Timer
}

// Close implements io.Closer: the keeper's end ends the session.
func (sh *shared) Close() error {
	sh.mu.Lock()
	cs := sh.cs
	sh.cs = nil
	if sh.waiting != nil {
		sh.waiting.Stop()
		sh.waiting = nil
	}
	sh.mu.Unlock()
	if cs != nil {
		cs.close()
	}
	return nil
}

// tunnel keeps a session open for a client stage, opening it on first use
// and again whenever the last one died. A session that can move is shared
// with the engine's other stages to the same server and user, each of
// which carries it over its own way and makes its way again when it is
// lost: the session goes on as long as one way carries it, and waits for
// one, for a while, when none does.
type tunnel struct {
	dial  func(ctx context.Context) (*leg, error)
	keep  *transport.Keeper
	key   string
	split bool
	last  bool // a way over DNS (way.last)
	renew transport.Renewal
	log   *slog.Logger

	mu      sync.Mutex
	cs      *clientSession
	own     *way // the stage's own way in cs
	sh      *shared
	closed  bool
	serving bool
	trouble chan struct{}
	done    chan struct{}

	restoring atomic.Bool
	renewsFor *clientSession // the session renewing runs for, under mu
}

// setup gives the tunnel what it dials with and what it is.
func (t *tunnel) setup(dial func(ctx context.Context) (*leg, error), env transport.Env, ks keys, log *slog.Logger) {
	t.dial, t.keep, t.key, t.split, t.renew, t.log = dial, env.Keep, ks.id(), env.Split, env.Renew, log
	t.trouble = make(chan struct{}, 1)
	t.done = make(chan struct{})
}

// Trouble implements transport.Troubler.
func (t *tunnel) Trouble() <-chan struct{} { return t.trouble }

func (t *tunnel) troubled() {
	select {
	case t.trouble <- struct{}{}:
	default:
	}
}

// Standing implements transport.Standing: the stage's own way carries its
// session and answers.
func (t *tunnel) Standing() bool {
	t.mu.Lock()
	cs, own := t.cs, t.own
	t.mu.Unlock()
	if cs == nil || cs.dead() {
		return false
	}
	if cs.d == nil {
		return true
	}
	return cs.d.answers(own)
}

// Shares implements transport.Standing.
func (t *tunnel) Shares() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sh != nil
}

// Close lets the session go: the stage's way no longer carries it, and the
// session ends if no other stage has it and none was chosen.
func (t *tunnel) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	close(t.done)
	cs, own, sh := t.cs, t.own, t.sh
	t.cs, t.own, t.sh = nil, nil, nil
	t.mu.Unlock()
	if cs == nil {
		return nil
	}
	leave := func() {
		if cs.d != nil && own != nil {
			cs.d.leave(own)
		}
	}
	if sh == nil {
		cs.close()
		return nil
	}
	sh.mu.Lock()
	sh.holders--
	if sh.holders > 0 || sh.cs != cs {
		sh.mu.Unlock()
		leave()
		return nil
	}
	if !sh.serving || cs.dead() {
		// Ended over the way there is, which tells the server.
		sh.cs = nil
		sh.mu.Unlock()
		cs.close()
		return nil
	}
	// Chosen once: it waits for the chain that takes over.
	leave()
	t.log.Debug("session left for the way that takes over")
	var timer *time.Timer
	timer = time.AfterFunc(cs.d.cfg.linger, func() {
		sh.mu.Lock()
		mine := sh.waiting == timer && sh.holders == 0 && sh.cs == cs
		if mine {
			sh.cs, sh.waiting = nil, nil
		}
		sh.mu.Unlock()
		if mine {
			cs.close()
		}
	})
	sh.waiting = timer
	sh.mu.Unlock()
	return nil
}

// Warm establishes a session now instead of on the first stream.
func (t *tunnel) Warm(ctx context.Context) error {
	_, err := t.session(ctx)
	return err
}

// OpenStream opens a stream to the server, establishing a session first if
// there is none or the last one died.
func (t *tunnel) OpenStream(ctx context.Context) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		cs, err := t.session(ctx)
		if err != nil {
			return nil, err
		}
		if cs.d != nil && cs.d.waylessFor() > 0 && !t.waitForWay(ctx, cs) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, errNoWay
		}
		stream, err := cs.mux.OpenStream()
		if err == nil {
			return stream, nil
		}
		t.discard(cs)
		if attempt == 1 {
			return nil, fmt.Errorf("session: open stream: %w", err)
		}
	}
}

// waitForWay waits for cs to have a way again, while it has been without
// one for less than wayWait; false if it did not come back in that time,
// or ctx, cs or the tunnel ended first.
func (t *tunnel) waitForWay(ctx context.Context, cs *clientSession) bool {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		w := cs.d.waylessFor()
		if w == 0 {
			return true
		}
		if w >= wayWait || cs.dead() {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-t.done:
			return false
		case <-tick.C:
		}
	}
}

// session returns the stage's session: the one it has, the one another
// stage has with the server and user, which its way then carries too, or
// a new one.
func (t *tunnel) session(ctx context.Context) (*clientSession, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, net.ErrClosed
	}
	if t.cs != nil && !t.cs.dead() {
		return t.cs, nil
	}
	t.dropLocked()
	l, err := t.dial(ctx)
	if err != nil {
		return nil, err
	}
	if !l.resume || t.keep == nil {
		cs, own, err := t.open(l)
		if err != nil {
			return nil, err
		}
		t.cs, t.own = cs, own
		t.renewFor(cs, l)
		return cs, nil
	}
	sh := t.keep.Get("session "+t.key, func() io.Closer { return &shared{} }).(*shared)
	for {
		sh.mu.Lock()
		cs := sh.cs
		if cs != nil && cs.dead() {
			sh.cs, cs = nil, nil
		}
		if cs == nil {
			cs, own, err := t.open(l)
			if err != nil {
				sh.mu.Unlock()
				return nil, err
			}
			sh.cs = cs
			t.hold(sh)
			sh.mu.Unlock()
			t.cs, t.own, t.sh = cs, own, sh
			t.renewFor(cs, l)
			return cs, nil
		}
		t.hold(sh)
		sh.mu.Unlock()
		own, err := t.join(cs, l)
		if err == nil {
			t.cs, t.own, t.sh = cs, own, sh
			t.log.Debug("this way carries the session too")
			t.renewFor(cs, l)
			return cs, nil
		}
		t.release(sh)
		if !errors.Is(err, errGone) {
			return nil, err
		}
		// The server no longer has it: it ends for everyone, and a new
		// one begins over this leg, which the server keeps listening on.
		t.log.Info("the server no longer has the session; a new one begins", "err", err)
		sh.mu.Lock()
		if sh.cs == cs {
			sh.cs = nil
		}
		sh.mu.Unlock()
		cs.close()
		l.resume = true
	}
}

// hold counts the tunnel among the holders of sh. Under sh.mu.
func (t *tunnel) hold(sh *shared) {
	sh.holders++
	if t.serving {
		sh.serving = true
	}
	if sh.waiting != nil {
		sh.waiting.Stop()
		sh.waiting = nil
	}
}

func (t *tunnel) release(sh *shared) {
	sh.mu.Lock()
	sh.holders--
	sh.mu.Unlock()
}

// dropLocked forgets a dead session. Under t.mu.
func (t *tunnel) dropLocked() {
	if t.cs == nil {
		return
	}
	cs, sh := t.cs, t.sh
	t.cs, t.own, t.sh = nil, nil, nil
	if sh != nil {
		t.release(sh)
	}
	cs.close()
}

// open starts a session over l: one that can move if the server keeps
// them, else smux over the leg itself.
func (t *tunnel) open(l *leg) (*clientSession, *way, error) {
	if !l.resume {
		mux, err := smux.Client(l.conn, smuxConfig())
		if err != nil {
			l.close()
			return nil, nil, err
		}
		t.log.Debug("session established")
		return &clientSession{mux: mux, close: func() {
			mux.Close()
			l.close()
		}}, nil, nil
	}
	id, err := newID()
	if err != nil {
		l.close()
		return nil, nil, err
	}
	// The hello goes first and the session's bytes after it, without
	// waiting for the welcome: a new session has nothing to send again.
	if err := writeHello(l.conn, hello{id: id, split: t.split}); err != nil {
		l.close()
		return nil, nil, err
	}
	d := newDurable(clientDurable, t.log)
	d.split = t.split
	cs := &clientSession{d: d, id: id}
	own, err := d.attachWay(legConn{l}, 0, wayOptions{onLost: t.lost(cs), last: t.last, leaves: l.leaves})
	if err != nil {
		return nil, nil, err
	}
	mux, err := smux.Client(d, durableSmuxConfig())
	if err != nil {
		d.Close()
		return nil, nil, err
	}
	cs.mux = mux
	cs.close = func() { closeMux(mux, d) }
	t.log.Debug("session established; it can move")
	return cs, own, nil
}

// join makes l carry cs too.
func (t *tunnel) join(cs *clientSession, l *leg) (*way, error) {
	l.raw.SetDeadline(time.Now().Add(handshakeTimeout))
	err := writeHello(l.conn, hello{join: true, split: t.split, id: cs.id, received: cs.d.hasReceived()})
	var status byte
	var peer uint64
	if err == nil {
		status, peer, err = readWelcome(l.conn)
	}
	l.raw.SetDeadline(time.Time{})
	if err != nil {
		l.close()
		return nil, err
	}
	if status != welcomeJoined {
		// The leg stays open: the server waits for a new hello on it.
		return nil, errGone
	}
	return cs.d.attachWay(legConn{l}, peer, wayOptions{onLost: t.lost(cs), last: t.last, leaves: l.leaves})
}

// lost is what the tunnel does when its own way in cs is lost: it makes
// the way again.
func (t *tunnel) lost(cs *clientSession) func(error) {
	return func(error) { t.restore(cs) }
}

// restore makes the tunnel's way again when it was lost, until it carries
// cs again, cs ends, or the tunnel is closed.
func (t *tunnel) restore(cs *clientSession) {
	if !t.restoring.CompareAndSwap(false, true) {
		return
	}
	defer t.restoring.Store(false)
	warn := time.AfterFunc(troubleAfter, func() {
		if !t.Standing() {
			t.troubled()
		}
	})
	defer warn.Stop()
	wait := 250 * time.Millisecond
	for attempt := 1; ; attempt++ {
		t.mu.Lock()
		mine := t.cs == cs && !t.closed
		own := t.own
		t.mu.Unlock()
		if !mine || cs.dead() {
			return
		}
		if attempt == 1 && own != nil && cs.d.carries(own) {
			// A way the tunnel had and let go (renewed) was lost: its
			// own carries the session.
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
		dialled := make(chan struct{})
		go func() {
			select {
			case <-t.done:
				cancel()
			case <-dialled:
			}
		}()
		l, err := t.dial(ctx)
		close(dialled)
		cancel()
		if err == nil && !l.resume {
			l.close()
			err = errors.New("the server no longer keeps sessions that can move")
		}
		if err == nil {
			var own *way
			own, err = t.join(cs, l)
			if err == nil {
				t.mu.Lock()
				if t.cs == cs && !t.closed {
					t.own = own
					t.mu.Unlock()
					t.log.Info("the way came back; it carries the session again", "attempt", attempt)
					return
				}
				t.mu.Unlock()
				cs.d.leave(own)
				return
			}
			if errors.Is(err, errGone) {
				l.close()
				t.log.Info("the server no longer has the session; it ends", "err", err)
				cs.close()
				return
			}
		}
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			// The user's time or traffic ran out meanwhile, or they
			// were turned off: there is nothing to come back to.
			t.log.Info("the server turns the user away; the session ends", "err", err)
			cs.close()
			return
		}
		t.log.Debug("the way is not back yet", "attempt", attempt, "err", err)
		if attempt == 1 {
			t.troubled()
		}
		select {
		case <-time.After(wait):
		case <-t.done:
			return
		}
		wait = min(2*wait, 8*time.Second)
	}
}

// renewCheck is how often a tunnel looks whether its way is due to be
// renewed.
var renewCheck = 10 * time.Second

// errNoRenewal says that the server cannot be asked to let a way go
// (noise.Leave): its ways are not renewed.
var errNoRenewal = errors.New("session: the server is of an older version and cannot let a way go; ways are not renewed")

// renewFor starts renewing the tunnel's way in cs, where asked to and the
// server, by l, can let a way go. Under t.mu.
func (t *tunnel) renewFor(cs *clientSession, l *leg) {
	if !t.renew.On() || t.last || cs.d == nil || !l.leaves || t.renewsFor == cs {
		return
	}
	t.renewsFor = cs
	go t.renewing(cs)
}

// pick is a value between r[0] and r[1], at random; 0 when r[1] is 0.
func pick[T ~int64 | ~uint64](r [2]T) T {
	if r[1] <= 0 {
		return 0
	}
	if r[1] <= r[0] {
		return r[1]
	}
	return r[0] + T(rand.Int64N(int64(r[1]-r[0])+1))
}

// renewing makes the tunnel's way anew when it is due (tunnel.renew),
// until cs ends or is no longer the tunnel's.
func (t *tunnel) renewing(cs *clientSession) {
	every := renewCheck
	if a := t.renew.After[0]; a > 0 && a/4 < every {
		every = max(a/4, 10*time.Millisecond)
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	var (
		of       *way
		age      time.Duration
		carry    uint64
		failures int
	)
	for {
		select {
		case <-t.done:
			return
		case <-tick.C:
		}
		t.mu.Lock()
		own, mine := t.own, t.cs == cs && !t.closed
		t.mu.Unlock()
		if !mine || cs.dead() {
			return
		}
		if own == nil || !cs.d.carries(own) {
			continue // being restored
		}
		if own != of {
			of, failures = own, 0
			age, carry = pick(t.renew.After), pick(t.renew.Bytes)
		}
		lived, carried := cs.d.wayUse(own)
		if (age == 0 || lived < age) && (carry == 0 || carried < carry) {
			continue
		}
		err := t.renewWay(cs, own)
		if err == nil {
			t.log.Info("the way's connection was made anew", "after", lived.Round(time.Second), "carried", carried)
			continue
		}
		if errors.Is(err, errNoRenewal) {
			t.log.Info(err.Error())
			return
		}
		// Not now: the old connection carries on, and a new one is
		// tried again a while later.
		failures++
		wait := min(time.Minute<<min(failures-1, 4), 15*time.Minute)
		if age > 0 {
			age = lived + wait
		}
		if carry > 0 {
			carry = carried + 64<<20
		}
		t.log.Debug("the way's connection could not be made anew", "err", err, "again in", wait)
	}
}

// renewWay makes a new connection over the tunnel's way, joins it to cs,
// and lets old go once the new one carries the session.
func (t *tunnel) renewWay(cs *clientSession, old *way) error {
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	go func() {
		select {
		case <-t.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	l, err := t.dial(ctx)
	if err != nil {
		return err
	}
	if !l.resume || !l.leaves {
		l.close()
		return errNoRenewal
	}
	own, err := t.join(cs, l)
	if err != nil {
		if errors.Is(err, errGone) {
			l.close()
		}
		return err
	}
	t.mu.Lock()
	if t.cs != cs || t.closed || t.own != old {
		t.mu.Unlock()
		cs.d.retire(own)
		return nil
	}
	t.own = own
	t.mu.Unlock()
	cs.d.retire(old)
	return nil
}

// Inherit implements transport.Inheritor: the engine chose this stage's
// chain, so the session it shares is kept for a while when the last stage
// lets it go, for the chain that takes over.
func (t *tunnel) Inherit(context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.serving = true
	if t.sh != nil {
		t.sh.mu.Lock()
		t.sh.serving = true
		t.sh.mu.Unlock()
	}
}

func (t *tunnel) discard(cs *clientSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cs == cs {
		t.dropLocked()
	}
}

// handshakeError says what went wrong in a client's handshake.
func handshakeError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var refused *noise.RefusedError
	if errors.As(err, &refused) {
		return err
	}
	return fmt.Errorf("session: handshake: %w", err)
}

// Pass is what an admitted session runs under: what it carries is counted,
// and it ends when told to.
type Pass struct {
	// Count is told the bytes the session carries from the client (in)
	// and to it (out), as they go: what the client's streams send and
	// get, once, however many ways carry it.
	Count func(in, out int)
	// Cut, once closed, ends the session.
	Cut <-chan struct{}
	// Done is called once, when the session has ended.
	Done func()
	// Attach, if set, is told of each way that carries the session while
	// it does: called when the way starts carrying it, and the function
	// it returns when the way stops.
	Attach func(way Way) (detach func())
	// Value is handed to the handler of every stream: PassOf(ctx).
	Value any
}

// Way is a connection that carries a session: the kind of way in, and
// where the client is.
type Way struct {
	// Kind is the server's name for the way in ("tls", "quic", …).
	Kind string
	// From is the client's address, "" where it is not known (a DNS
	// way's client is behind resolvers).
	From string
}

// Hello is what a server knows of a client when it decides about it.
type Hello struct {
	// Device names the device the client runs on, in hex; "" for a
	// client that does not say.
	Device string
	Way
}

// Gate decides about a client by its key: nil for a client without one
// (a link made before users existed). A client it does not know (known
// false) hears nothing; one it knows and refuses is told the reason; one
// it lets in gets a pass.
type Gate func(user []byte, hello Hello) (pass *Pass, reason noise.Refusal, known bool)

type passKey struct{}

// PassOf returns the pass of the session a stream's handler runs in.
func PassOf(ctx context.Context) (*Pass, bool) {
	p, ok := ctx.Value(passKey{}).(*Pass)
	return p, ok
}

// ServerConfig configures the server side of sessions.
type ServerConfig struct {
	PrivateKey []byte
	// Gate decides who is let in. Nil lets every client in, with a key
	// or without, and counts nothing.
	Gate Gate
	// MTU is the largest packet the link carries towards clients (KCP
	// only).
	MTU int
	// MTUFor, if set, gives the largest packet for one client, when that
	// differs between clients (KCP only).
	MTUFor func(client net.Addr) int
	Logger *slog.Logger
	// Sessions, if set, keeps sessions that can move (noise.Ways), so
	// that a client whose way is lost takes its session up again over
	// another; one for every way the server has. Nil: none can move.
	Sessions *Sessions
	// Way is the name of the way in this configuration serves, for the
	// gate and the pass.
	Way string
	// OverDNS says that the way is over DNS: a session it carries with
	// other ways sends its bytes on it only while none of those answers.
	OverDNS bool
}

func (cfg *ServerConfig) logger() *slog.Logger {
	if cfg.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return cfg.Logger
}

// serverLeaves says that a server lets ways go when asked (noise.Leave);
// false only in tests, for a server from before.
var serverLeaves = true

// Secured is a connection whose handshake is done, ready to Run.
type Secured struct {
	conn   *noise.Conn
	pass   *Pass
	user   []byte
	resume bool // the session can move
	leaves bool // and its ways be let go (noise.Leave)
	way    Way
	done   sync.Once
}

// User returns the client's key, nil for a client without one.
func (s *Secured) User() []byte { return s.user }

// Close closes the connection without running it.
func (s *Secured) Close() error {
	err := s.conn.Close()
	s.release()
	return err
}

// release is done with the connection's pass.
func (s *Secured) release() {
	s.done.Do(func() {
		if s.pass != nil && s.pass.Done != nil {
			s.pass.Done()
		}
	})
}

// Handshake runs the server's side of the handshake over rw. Something
// that is not a handshake for this server, or comes from a user it does
// not know, fails with noise.ErrNotHandshake and nothing sent back; a user
// it refuses fails with a *noise.RefusedError, after being told.
func Handshake(rw io.ReadWriteCloser, cfg ServerConfig) (*Secured, error) {
	from := ""
	if c, ok := rw.(interface{ RemoteAddr() net.Addr }); ok && c.RemoteAddr() != nil {
		from = c.RemoteAddr().String()
	}
	return HandshakeFrom(rw, cfg, from)
}

// HandshakeFrom is Handshake for a client at the address from, where rw
// does not say it ("" where it is not known).
func HandshakeFrom(rw io.ReadWriteCloser, cfg ServerConfig, from string) (*Secured, error) {
	way := Way{Kind: cfg.Way, From: from}
	var pass *Pass
	admit := func(user, device []byte) (noise.Refusal, bool) {
		if cfg.Gate == nil {
			return noise.Admitted, true
		}
		p, reason, known := cfg.Gate(user, Hello{Device: hex.EncodeToString(device), Way: way})
		pass = p
		return reason, known
	}
	var offer noise.Features
	if cfg.Sessions != nil {
		offer = noise.Ways
		if serverLeaves {
			offer |= noise.Leave
		}
	}
	conn, user, agreed, err := noise.AcceptOffering(rw, cfg.PrivateKey, admit, offer)
	if err != nil {
		if pass != nil && pass.Done != nil {
			pass.Done()
		}
		return nil, err
	}
	resume := agreed&noise.Ways != 0
	return &Secured{conn: conn, pass: pass, user: user, resume: resume, leaves: resume && agreed&noise.Leave != 0, way: way}, nil
}

// Run carries smux over a secured connection and calls handle, in its own
// goroutine, for every stream the client opens, until the session ends,
// its pass is cut, or ctx is cancelled. It closes the connection and
// returns once every handler has finished.
//
// A session that can move outlives the connection: Run returns when the
// connection ends, and the session waits for its client to come back
// over another (ServerConfig.Sessions).
func Run(ctx context.Context, s *Secured, cfg ServerConfig, handle func(context.Context, net.Conn)) {
	if s.resume && cfg.Sessions != nil {
		cfg.Sessions.run(ctx, s, cfg, handle)
		return
	}
	defer s.Close()
	defer attach(s.pass, s.way)()
	rw := passed(s.conn, s.pass)
	mux, err := smux.Server(rw, smuxConfig())
	if err != nil {
		return
	}
	serve(ctx, mux, rw, s.pass, cfg.logger(), handle)
}

// attach tells pass of a way that carries its session, and returns what
// tells it the way no longer does.
func attach(pass *Pass, way Way) func() {
	if pass == nil || pass.Attach == nil {
		return func() {}
	}
	detach := pass.Attach(way)
	var once sync.Once
	return func() {
		if detach != nil {
			once.Do(detach)
		}
	}
}

// passed is rw counted by pass, if it counts, and refused once pass is
// cut.
func passed(rw io.ReadWriteCloser, pass *Pass) io.ReadWriteCloser {
	if pass == nil {
		return rw
	}
	return &counted{rw: rw, count: pass.Count, cut: pass.Cut}
}

// serve hands the streams of mux to handle until the session ends, its
// pass is cut or ctx is cancelled, and returns once every handler has
// finished. under is what mux runs over, closed before it.
func serve(ctx context.Context, mux *smux.Session, under io.Closer, pass *Pass, log *slog.Logger, handle func(context.Context, net.Conn)) {
	shut := func() { closeMux(mux, under) }
	defer shut()
	if pass != nil {
		ctx = context.WithValue(ctx, passKey{}, pass)
	}
	stop := context.AfterFunc(ctx, shut)
	defer stop()
	if pass != nil && pass.Cut != nil {
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-pass.Cut:
				log.Debug("session cut")
				shut()
			case <-done:
			}
		}()
	}
	log.Debug("session started")

	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		stream, err := mux.AcceptStream()
		if err != nil {
			if !errors.Is(err, smux.ErrGoAway) && !mux.IsClosed() {
				log.Debug("accept stream", "err", err)
			}
			log.Debug("session ended")
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer stream.Close()
			handle(ctx, stream)
		}()
	}
}

// counted tells a pass what goes through a session, and carries nothing
// more once the pass is cut: a session whose quota was used up by what it
// just carried stops there, not when it is next looked at.
type counted struct {
	rw    io.ReadWriteCloser
	count func(in, out int) // nil: nothing is counted
	cut   <-chan struct{}
}

// errCut is what a session's reads and writes fail with once it is cut.
var errCut = errors.New("session: cut")

func (c *counted) isCut() bool {
	select {
	case <-c.cut:
		return true
	default:
		return false
	}
}

func (c *counted) Read(p []byte) (int, error) {
	if c.isCut() {
		return 0, errCut
	}
	n, err := c.rw.Read(p)
	if n > 0 && c.count != nil {
		c.count(n, 0)
	}
	return n, err
}

func (c *counted) Write(p []byte) (int, error) {
	if c.isCut() {
		return 0, errCut
	}
	n, err := c.rw.Write(p)
	if n > 0 && c.count != nil {
		c.count(0, n)
	}
	return n, err
}

func (c *counted) Close() error { return c.rw.Close() }

func smuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveTimeout = idleTimeout
	cfg.MaxStreamBuffer = 1 << 20
	return cfg
}

// closeMux closes mux and what it runs over. smux lets its writers go when
// it is closed, while its sender may still be about to read what one of
// them handed it; it stops reading once a write fails. So what it runs
// over is closed first, and a stream is opened, whose write fails, before
// mux is closed.
func closeMux(mux *smux.Session, under io.Closer) {
	under.Close()
	if st, err := mux.OpenStream(); err == nil {
		st.Close()
	}
	mux.Close()
}

// durableSmuxConfig is smuxConfig for a session that can move: whether
// the far end is there is the durable connection's to tell, and a session
// waiting for its way is not dead.
func durableSmuxConfig() *smux.Config {
	cfg := smuxConfig()
	cfg.KeepAliveDisabled = true
	return cfg
}
