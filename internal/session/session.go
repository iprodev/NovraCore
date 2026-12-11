// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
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

// secure runs the client's handshake over rw, and says whether the server
// takes sessions up again over another way (noise.Resume). A client
// without a user key cannot ask.
func (k keys) secure(rw io.ReadWriteCloser) (*noise.Conn, bool, error) {
	if k.user != nil {
		conn, agreed, err := noise.ClientOffering(rw, k.server, k.user, noise.Resume)
		return conn, agreed&noise.Resume != 0, err
	}
	conn, err := noise.Client(rw, k.server)
	return conn, false, err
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
	resume bool // the server takes sessions up again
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

	// A session that can move: its durable connection, its name, and
	// whether a way is being looked for.
	d         *durable
	id        [idSize]byte
	moving    sync.Mutex
	restoring atomic.Bool
	troubled  atomic.Bool // without a way for a while: new streams fail
}

// errNoWay is what a new stream fails with while its session waits for a
// way: what is open waits, what is new does not, so that it is seen.
var errNoWay = errors.New("session: the way to the server was lost; another is being looked for")

// waiting reports whether cs has been without a way for a while.
func (cs *clientSession) waiting() bool {
	if cs.d == nil || !cs.troubled.Load() {
		return false
	}
	if cs.d.hasWay() {
		cs.troubled.Store(false)
		return false
	}
	return true
}

// Close implements io.Closer, for the keeper.
func (cs *clientSession) Close() error {
	cs.close()
	return nil
}

func (cs *clientSession) dead() bool {
	return cs.mux.IsClosed() || (cs.d != nil && cs.d.isClosed())
}

// troubleAfter is how long a session may wait for its way before the
// engine is told (transport.Troubler).
var troubleAfter = 3 * time.Second

// tunnel keeps one session open for a client stage, opening it on first use
// and again whenever the last one died. A session that can move is taken
// up again when its way is lost, over the same way while the stage lives;
// when the stage's chain is closed, it is left in the keeper for the chain
// that takes over, if the engine had chosen this one (Inherit).
type tunnel struct {
	dial func(ctx context.Context) (*leg, error)
	keep *transport.Keeper
	key  string
	log  *slog.Logger

	mu      sync.Mutex
	cur     *clientSession
	closed  bool
	serving bool
	trouble chan struct{}
	done    chan struct{}
}

// setup gives the tunnel what it dials with and what it is.
func (t *tunnel) setup(dial func(ctx context.Context) (*leg, error), keep *transport.Keeper, ks keys, log *slog.Logger) {
	t.dial, t.keep, t.key, t.log = dial, keep, ks.id(), log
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

// Close ends the current session and refuses new streams. A session that
// can move, of a tunnel the engine chose, is left in the keeper instead.
func (t *tunnel) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	close(t.done)
	cs := t.cur
	t.cur = nil
	park := t.serving && t.keep != nil
	t.mu.Unlock()
	if cs == nil {
		return nil
	}
	if park && cs.d != nil && !cs.dead() {
		cs.d.setOnLost(nil)
		t.keep.Park(t.key, cs, cs.d.cfg.linger)
		t.log.Debug("session left for the way that takes over")
		return nil
	}
	cs.close()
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
		if cs.waiting() {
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

func (t *tunnel) session(ctx context.Context) (*clientSession, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, net.ErrClosed
	}
	if t.cur != nil && !t.cur.dead() {
		return t.cur, nil
	}
	if t.cur != nil {
		t.cur.close()
		t.cur = nil
	}
	l, err := t.dial(ctx)
	if err != nil {
		return nil, err
	}
	cs, err := t.open(l)
	if err != nil {
		return nil, err
	}
	t.cur = cs
	return cs, nil
}

// open starts a session over l: one that can move if the server takes
// sessions up again, else smux over the leg itself.
func (t *tunnel) open(l *leg) (*clientSession, error) {
	if !l.resume {
		mux, err := smux.Client(l.conn, smuxConfig())
		if err != nil {
			l.close()
			return nil, err
		}
		t.log.Debug("session established")
		return &clientSession{mux: mux, close: func() {
			mux.Close()
			l.close()
		}}, nil
	}
	id, err := newID()
	if err != nil {
		l.close()
		return nil, err
	}
	// The hello goes first and the session's bytes after it, without
	// waiting for the welcome: a new session has nothing to send again.
	if err := writeHello(l.conn, hello{id: id}); err != nil {
		l.close()
		return nil, err
	}
	d := newDurable(clientDurable, t.log)
	if _, err := d.attach(legConn{l}, 0); err != nil {
		return nil, err
	}
	mux, err := smux.Client(d, durableSmuxConfig())
	if err != nil {
		d.Close()
		return nil, err
	}
	cs := &clientSession{mux: mux, d: d, id: id}
	cs.close = func() { closeMux(mux, d) }
	d.setOnLost(func() { t.restore(cs) })
	t.log.Debug("session established; it can move")
	return cs, nil
}

// resume takes cs up again over l.
func (t *tunnel) resume(cs *clientSession, l *leg) error {
	cs.moving.Lock()
	defer cs.moving.Unlock()
	received, err := cs.d.prepare()
	if err != nil {
		l.close()
		return err
	}
	l.raw.SetDeadline(time.Now().Add(handshakeTimeout))
	err = writeHello(l.conn, hello{resume: true, id: cs.id, received: received})
	var status byte
	var peer uint64
	if err == nil {
		status, peer, err = readWelcome(l.conn)
	}
	l.raw.SetDeadline(time.Time{})
	if err != nil {
		l.close()
		return err
	}
	if status != welcomeResumed {
		l.close()
		return errGone
	}
	_, err = cs.d.attach(legConn{l}, peer)
	return err
}

// restore looks for the way again when cs lost it, over the tunnel's own
// way, until cs comes back, ends, or is no longer the tunnel's.
func (t *tunnel) restore(cs *clientSession) {
	if !cs.restoring.CompareAndSwap(false, true) {
		return
	}
	defer cs.restoring.Store(false)
	warn := time.AfterFunc(troubleAfter, func() {
		if !cs.d.hasWay() && !cs.d.isClosed() {
			cs.troubled.Store(true)
			t.troubled()
		}
	})
	defer warn.Stop()
	wait := 250 * time.Millisecond
	for attempt := 1; ; attempt++ {
		t.mu.Lock()
		mine := t.cur == cs && !t.closed
		t.mu.Unlock()
		if !mine || cs.d.isClosed() || cs.d.hasWay() {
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
		if err == nil {
			if !l.resume {
				l.close()
				t.log.Info("the server no longer takes the session up again; it is started anew")
				cs.close()
				return
			}
			err = t.resume(cs, l)
			if err == nil {
				cs.troubled.Store(false)
				t.log.Info("the session's way came back; what was open goes on", "attempt", attempt)
				return
			}
			if errors.Is(err, errGone) || errors.Is(err, errMismatch) {
				t.log.Info("the session could not be taken up again; it is started anew", "err", err)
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
		t.log.Debug("the session's way is not back yet", "attempt", attempt, "err", err)
		if attempt == 1 {
			cs.troubled.Store(true)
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

// Inherit implements transport.Inheritor: the session a closed chain left
// for this server and user, if any, is taken up over this way, and the
// tunnel leaves its own behind from now on.
func (t *tunnel) Inherit(ctx context.Context) {
	t.mu.Lock()
	t.serving = true
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return
	}
	v := t.keep.Take(t.key)
	parked, ok := v.(*clientSession)
	if !ok {
		if v != nil {
			v.Close()
		}
		return
	}
	if parked.dead() {
		parked.close()
		return
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	l, err := t.dial(ctx)
	if err == nil && !l.resume {
		l.close()
		err = errors.New("the server no longer takes sessions up again")
	}
	if err == nil {
		err = t.resume(parked, l)
	}
	if err != nil {
		t.log.Info("the session could not be carried over to this way; what was open ends", "err", err)
		parked.close()
		return
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		parked.close()
		return
	}
	old := t.cur
	t.cur = parked
	t.mu.Unlock()
	parked.troubled.Store(false)
	parked.d.setOnLost(func() { t.restore(parked) })
	if old != nil {
		old.close() // made to try this way; nothing of the user's is on it
	}
	t.log.Info("the session moved to this way; what was open goes on")
}

func (t *tunnel) discard(cs *clientSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur == cs {
		t.cur.close()
		t.cur = nil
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
	// Count is told the bytes of plaintext from the client (in) and to it
	// (out), as they go.
	Count func(in, out int)
	// Cut, once closed, ends the session.
	Cut <-chan struct{}
	// Done is called once, when the session has ended.
	Done func()
	// Value is handed to the handler of every stream: PassOf(ctx).
	Value any
}

// Gate decides about a client by its key: nil for a client without one
// (a link made before users existed). A client it does not know (known
// false) hears nothing; one it knows and refuses is told the reason; one
// it lets in gets a pass.
type Gate func(user []byte) (pass *Pass, reason noise.Refusal, known bool)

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
	// Sessions, if set, keeps sessions that can move (noise.Resume), so
	// that a client whose way is lost takes its session up again over
	// another; one for every way the server has. Nil: none can move.
	Sessions *Sessions
}

func (cfg *ServerConfig) logger() *slog.Logger {
	if cfg.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return cfg.Logger
}

// Secured is a connection whose handshake is done, ready to Run.
type Secured struct {
	conn   *noise.Conn
	pass   *Pass
	user   []byte
	resume bool // the session can move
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
	var pass *Pass
	admit := func(user []byte) (noise.Refusal, bool) {
		if cfg.Gate == nil {
			return noise.Admitted, true
		}
		p, reason, known := cfg.Gate(user)
		pass = p
		return reason, known
	}
	var offer noise.Features
	if cfg.Sessions != nil {
		offer = noise.Resume
	}
	conn, user, agreed, err := noise.AcceptOffering(rw, cfg.PrivateKey, admit, offer)
	if err != nil {
		if pass != nil && pass.Done != nil {
			pass.Done()
		}
		return nil, err
	}
	return &Secured{conn: conn, pass: pass, user: user, resume: agreed&noise.Resume != 0}, nil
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
	rw := passed(s.conn, s.pass)
	mux, err := smux.Server(rw, smuxConfig())
	if err != nil {
		return
	}
	serve(ctx, mux, rw, s.pass, cfg.logger(), handle)
}

// passed is rw counted by pass, if it counts.
func passed(conn *noise.Conn, pass *Pass) io.ReadWriteCloser {
	if pass != nil && pass.Count != nil {
		return &counted{Conn: conn, count: pass.Count, cut: pass.Cut}
	}
	return conn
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
	*noise.Conn
	count func(in, out int)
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
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.count(n, 0)
	}
	return n, err
}

func (c *counted) Write(p []byte) (int, error) {
	if c.isCut() {
		return 0, errCut
	}
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.count(0, n)
	}
	return n, err
}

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
