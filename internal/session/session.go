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
	"github.com/iprodev/novracore/internal/wire"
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

// offers is what a client offers its server.
var offers = noise.Ways | noise.Leave | noise.Pad | noise.Fill | noise.FillMore | noise.Short | noise.Early | noise.Times | sealing

// sealing is noise.AES on a machine whose processor does AES-GCM itself, and nothing on
// another: what either end offers of it.
var sealing = func() noise.Features {
	if noise.FastAES() {
		return noise.AES
	}
	return 0
}()

// secure runs the client's handshake over rw, and says what the server
// takes of what the client offers: sessions that can move and be carried
// by several ways (noise.Ways), and ways let go (noise.Leave). A client
// without a user key cannot ask.
func (k keys) secure(rw io.ReadWriteCloser) (*noise.Conn, noise.Features, error) {
	return k.offering(rw, offers)
}

// offering is secure, the client offering only so much.
func (k keys) offering(rw io.ReadWriteCloser, offers noise.Features) (*noise.Conn, noise.Features, error) {
	if k.user != nil {
		conn, agreed, err := noise.ClientFrom(rw, k.server, k.user, offers, deviceName())
		if agreed&noise.Ways == 0 {
			agreed = 0
		}
		if err == nil {
			conn.Cork(corkFor)
		}
		return conn, agreed, err
	}
	conn, err := noise.Client(rw, k.server)
	if err == nil {
		conn.Cork(corkFor)
	}
	return conn, 0, err
}

// corkFor is how long the first things said on a way are held, to go in
// one piece: the hello and the session's first frames from a client, the
// welcome and the first answers from a server. A web page's first request
// is one piece; many small ones, one after another at once, are not what
// a web site sees.
var corkFor = 5 * time.Millisecond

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
	conn   io.ReadWriteCloser // *noise.Conn, or the many it is made of (bundle)
	raw    net.Conn           // what the handshake ran over, for deadlines
	under  net.Conn           // the connection below, where raw does not say its addresses; nil, raw does
	close  func()
	resume bool // the server keeps sessions that can move
	leaves bool // and lets their ways go when asked (noise.Leave)
	pads   bool // and takes pad frames (noise.Pad)
	fills  bool // and fills a way when asked (noise.Fill)
	more   bool // and with more than transport.ProofSize (noise.FillMore)
	shorts bool // and takes a way that is made of short connections (noise.Short)
	early  bool // and what one is with the request that opens it (noise.Early)
	times  bool // and says when what it acknowledges came (noise.Times)
	// said: a short connection, of which that was said so. ticket: its TLS goes on with an
	// earlier one's session; dear, that it does not, and the next one's to the same place may.
	said, ticket, dear bool
	// asked, of one that said it so, is how many packets had gone through as its request went.
	asked int
	// short is what it is made of, if it is; rtt, how long a word takes on it then.
	short *bundle
	rtt   time.Duration
	// meter counts the packets of the leg's connections.
	meter *wire.Meter
	// outgrown, if set, is closed once the link below has no room any
	// more for the packets the server sends on it (transport.Outgrower).
	outgrown <-chan struct{}
	// news, if set, is when it last had an answer that says nothing of the
	// session (wayOptions).
	news func() time.Time
	// ports, if set, is what goes on over another of the server's ports; or, ownPorts, of
	// the device's, the server having one (HTTP/3's).
	ports    ports
	ownPorts bool
	// shown is the name a decoy showed on it (transport.Shows).
	shown string
	// begun is when its making was.
	begun time.Time
}

// ports is a connection that can go on over another of its server's ports,
// with all that is under way on it (QUIC's).
type ports interface {
	// Quiet is since when nothing has come on the port it is on: since a
	// packet last came, or since the first went; now where none has.
	Quiet() time.Time
	// Stopped has it go on over another: nothing comes on the one it is on,
	// though an answer is due.
	Stopped()
	// InARow is how often it was so with nothing having come since on any
	// port it went on to.
	InARow() int
	// RTT is how soon the far end answers its packets.
	RTT() time.Duration
}

// agreedOn sets what l's handshake agreed on, and returns l.
func (l *leg) agreedOn(agreed noise.Features) *leg {
	l.resume = agreed&noise.Ways != 0
	l.leaves = l.resume && agreed&noise.Leave != 0
	l.pads = l.resume && agreed&noise.Pad != 0
	l.fills = l.resume && agreed&noise.Fill != 0
	l.more = l.fills && agreed&noise.FillMore != 0
	l.shorts = l.resume && agreed&noise.Short != 0
	l.early = l.shorts && agreed&noise.Early != 0
	l.times = l.resume && agreed&noise.Times != 0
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
	// Kind is the server's name for the way in ("tls", "quic", …), and Port the
	// port it is on.
	Kind string
	Port int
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
	// Pace, if set, says what one client took of the packets for it since it was last
	// asked: how many, how few still waited then at the least, and whether it asks the
	// server itself, with no resolver between (KCP only; follow).
	Pace   func(client net.Addr) (taken, left int, itself bool)
	Logger *slog.Logger
	// Sessions, if set, keeps sessions that can move (noise.Ways), so
	// that a client whose way is lost takes its session up again over
	// another; one for every way the server has. Nil: none can move.
	Sessions *Sessions
	// Way is the name of the way in this configuration serves, and Port its
	// port, for the gate and the pass.
	Way  string
	Port int
	// SmallFirst says that the way is over QUIC and takes first packets of less than 1200 bytes.
	SmallFirst bool
	// OverDNS says that the way is over DNS: a session it carries with
	// other ways sends its bytes on it only while none of those answers.
	OverDNS bool
	// MostStreams, if set, says how many streams one session may have
	// open at once (an application's connections, each one): more are
	// refused at once. It is asked as each session begins: 0,
	// DefaultMostStreams; below 0, any number. Unset, DefaultMostStreams.
	MostStreams func() int
	// Name is the way in as the log names it, as "reality:8443"; Way if
	// not set.
	Name string
	// DeviceConns, if set, says how many connections a device may have over the way at
	// once (seats.go), two at the least; 0, any number. It is asked as each is made.
	DeviceConns func() int
}

// deviceConns is how many connections a device may have over the way; 0, any number.
func (cfg *ServerConfig) deviceConns() int {
	if cfg.DeviceConns == nil {
		return 0
	}
	if n := cfg.DeviceConns(); n > 0 {
		return max(n, 2)
	}
	return 0
}

// DefaultMostStreams is how many streams a session may have open at once
// where its server says nothing: more than a phone's applications open,
// and a bound on what one device, a torrent client say, holds of the
// server's sockets.
const DefaultMostStreams = 1024

// mostStreams is how many streams a session may have open; 0, any.
func (cfg *ServerConfig) mostStreams() int {
	most := 0
	if cfg.MostStreams != nil {
		most = cfg.MostStreams()
	}
	switch {
	case most == 0:
		return DefaultMostStreams
	case most < 0:
		return 0
	}
	return most
}

// name is how the log names the way in.
func (cfg *ServerConfig) name() string {
	if cfg.Name != "" {
		return cfg.Name
	}
	return cfg.Way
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

// serverFillsMore says that a server fills a way with more than 64 KiB where so
// much is asked for (noise.FillMore); without, it is as one of before (a
// variable for tests).
var serverFillsMore = true

// ServerShorts says that a server takes a way that is made of short connections
// (noise.Short); without, it is as one of before (a variable for tests, the engine's too).
var ServerShorts = true

// Secured is a connection whose handshake is done, ready to Run.
type Secured struct {
	conn   secured
	pass   *Pass
	user   []byte
	resume bool // the session can move
	leaves bool // and its ways be let go (noise.Leave)
	pads   bool // and its ways take pad frames (noise.Pad)
	fills  bool // and are filled when asked (noise.Fill)
	shorts bool // and are made of short connections (noise.Short)
	times  bool // and say when what they acknowledge came (noise.Times)
	// short: it is the many connections a way is made of, not one.
	short bool
	way   Way
	// sent is wayOptions'.
	sent func() []any
	// answered is when the client's handshake was; made, how long after that its next word
	// came, a round trip (wayOptions).
	answered time.Time
	made     time.Duration
	// dev is the device it is of, and seat, its place among that's connections.
	dev  deviceKey
	seat *seat
	done sync.Once
}

// secured is what a session runs over: a connection (*noise.Conn), or many that are one.
type secured interface {
	io.ReadWriteCloser
	Cork(d time.Duration)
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
	s, _, err := handshake(rw, cfg, from)
	if err == nil {
		s.conn.Cork(corkFor)
	}
	return s, err
}

// handshake is HandshakeFrom, what is written after not held; and returns what came with the
// client's first message.
func handshake(rw io.ReadWriteCloser, cfg ServerConfig, from string) (s *Secured, more []byte, err error) {
	way := Way{Kind: cfg.Way, Port: cfg.Port, From: from}
	var pass *Pass
	name := ""
	admit := func(user, device []byte) (noise.Refusal, bool) {
		name = hex.EncodeToString(device)
		if cfg.Gate == nil {
			return noise.Admitted, true
		}
		p, reason, known := cfg.Gate(user, Hello{Device: hex.EncodeToString(device), Way: way})
		pass = p
		return reason, known
	}
	var offer noise.Features
	if !ServerOfBefore.Load() {
		offer = sealing
	}
	if cfg.Sessions != nil {
		offer |= noise.Ways
		if serverLeaves {
			offer |= noise.Leave
		}
		offer |= noise.Pad | noise.Fill
		if !ServerOfBefore.Load() && !cfg.OverDNS {
			offer |= noise.Times
		}
		if serverFillsMore {
			offer |= noise.FillMore
		}
		if ServerShorts {
			offer |= noise.Short
			if !ServerOfBefore.Load() {
				offer |= noise.Early
			}
		}
	}
	if cfg.SmallFirst {
		offer |= noise.SmallFirst
	}
	conn, user, agreed, more, err := noise.AcceptMore(rw, cfg.PrivateKey, admit, offer)
	if err != nil {
		if pass != nil && pass.Done != nil {
			pass.Done()
		}
		return nil, nil, err
	}
	resume := agreed&noise.Ways != 0
	return &Secured{conn: conn, pass: pass, user: user, resume: resume, leaves: resume && agreed&noise.Leave != 0, pads: resume && agreed&noise.Pad != 0, fills: resume && agreed&noise.Fill != 0, shorts: resume && agreed&noise.Short != 0, times: resume && agreed&noise.Times != 0, way: way, sent: sentOn(rw), answered: time.Now(), dev: deviceOf(user, name, from)}, more, nil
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
	serve(ctx, mux, rw, s.pass, cfg.logger(), nil, cfg.mostStreams(), handle)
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
// wrap, if not nil, is put around each stream before handle has it.
func serve(ctx context.Context, mux *smux.Session, under io.Closer, pass *Pass, log *slog.Logger, wrap func(net.Conn) net.Conn, most int, handle func(context.Context, net.Conn)) {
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
	var (
		open    atomic.Int32
		refused int
		said    time.Time
	)
	for {
		stream, err := mux.AcceptStream()
		if err != nil {
			if !errors.Is(err, smux.ErrGoAway) && !mux.IsClosed() {
				log.Debug("accept stream", "err", err)
			}
			log.Debug("session ended")
			return
		}
		if most > 0 && int(open.Load()) >= most {
			// As many of the device's connections as one of its
			// connections to the server may carry are open: the new one
			// is refused at once, and said so once a minute.
			stream.Close()
			refused++
			if time.Since(said) >= time.Minute {
				log.Warn("a device has as many connections open as it may; new ones are refused", "most", most, "refused", refused)
				said, refused = time.Now(), 0
			}
			continue
		}
		open.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer open.Add(-1)
			defer stream.Close()
			if wrap != nil {
				handle(ctx, wrap(stream))
				return
			}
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

// WriteBuffers is Write for what is in pieces (pieces).
func (c *counted) WriteBuffers(v [][]byte) (int, error) {
	if c.isCut() {
		return 0, errCut
	}
	n, err := writePieces(c.rw, v)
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
	// What all streams together may have come and not yet read. Once it is
	// full smux reads nothing more, for any stream: at its usual 4 MiB,
	// four streams whose programs had stopped reading (videos paused)
	// stopped the whole session, though its ways still answered.
	cfg.MaxReceiveBuffer = 32 << 20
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
