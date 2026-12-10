// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"

	"github.com/xtaci/smux"

	"github.com/iprodev/novracore/internal/noise"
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

// secure runs the client's handshake over rw.
func (k keys) secure(rw io.ReadWriteCloser) (*noise.Conn, error) {
	if k.user != nil {
		return noise.ClientUser(rw, k.server, k.user)
	}
	return noise.Client(rw, k.server)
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

// clientSession is one live session of a client.
type clientSession struct {
	mux   *smux.Session
	close func()
}

// tunnel keeps one session open for a client stage, opening it on first use
// and again whenever the last one died.
type tunnel struct {
	dial func(ctx context.Context) (*clientSession, error)

	mu     sync.Mutex
	cur    *clientSession
	closed bool
}

// Close ends the current session and refuses new streams.
func (t *tunnel) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	if t.cur != nil {
		t.cur.close()
		t.cur = nil
	}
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
	if t.cur != nil && !t.cur.mux.IsClosed() {
		return t.cur, nil
	}
	if t.cur != nil {
		t.cur.close()
		t.cur = nil
	}
	cs, err := t.dial(ctx)
	if err != nil {
		return nil, err
	}
	t.cur = cs
	return cs, nil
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
}

func (cfg *ServerConfig) logger() *slog.Logger {
	if cfg.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return cfg.Logger
}

// Secured is a connection whose handshake is done, ready to Run.
type Secured struct {
	conn *noise.Conn
	pass *Pass
	user []byte
	done sync.Once
}

// User returns the client's key, nil for a client without one.
func (s *Secured) User() []byte { return s.user }

// Close closes the connection without running it.
func (s *Secured) Close() error {
	err := s.conn.Close()
	s.done.Do(func() {
		if s.pass != nil && s.pass.Done != nil {
			s.pass.Done()
		}
	})
	return err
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
	conn, user, err := noise.Accept(rw, cfg.PrivateKey, admit)
	if err != nil {
		if pass != nil && pass.Done != nil {
			pass.Done()
		}
		return nil, err
	}
	return &Secured{conn: conn, pass: pass, user: user}, nil
}

// Run carries smux over a secured connection and calls handle, in its own
// goroutine, for every stream the client opens, until the session ends,
// its pass is cut, or ctx is cancelled. It closes the connection and
// returns once every handler has finished.
func Run(ctx context.Context, s *Secured, cfg ServerConfig, handle func(context.Context, net.Conn)) {
	log := cfg.logger()
	defer s.Close()
	var rw io.ReadWriteCloser = s.conn
	if s.pass != nil {
		ctx = context.WithValue(ctx, passKey{}, s.pass)
		if s.pass.Count != nil {
			rw = &counted{Conn: s.conn, count: s.pass.Count, cut: s.pass.Cut}
		}
	}
	mux, err := smux.Server(rw, smuxConfig())
	if err != nil {
		return
	}
	defer mux.Close()
	stop := context.AfterFunc(ctx, func() { mux.Close() })
	defer stop()
	if s.pass != nil && s.pass.Cut != nil {
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-s.pass.Cut:
				log.Debug("session cut")
				mux.Close()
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
