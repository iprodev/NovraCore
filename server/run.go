// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iprodev/novracore/certs"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/torrents"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpfrag"
)

// saveEvery is how often what users have used is written to the state
// file, and users whose time has run out are let go.
const saveEvery = time.Minute

// apiRetryEvery is how often a management API whose address something
// else has is tried again. A variable for tests.
var apiRetryEvery = 30 * time.Second

// Server is a server run from its configuration file.
type Server struct {
	path string
	dir  string
	log  *slog.Logger
	// relayed are the clients of this server's own TURN ways.
	relayed relayed
	now     func() time.Time

	key    []byte
	public []byte
	book   *book

	// The certificates of the ways in, by what they are made from, and
	// the host key of the SSH ways and the WebRTC ways' certificate: made
	// or read when first needed.
	certMu  sync.Mutex
	certs   map[string]*certificate
	sshKey  ssh.Signer
	rtcCert *tls.Certificate
	// guess are those who guess the passwords of the SSH ways, by where each way listens.
	guessMu sync.Mutex
	guess   map[string]*guessers

	// editing is held while the file is changed or read again, so that
	// one change is made on the other and none is lost.
	editing sync.Mutex
	mu      sync.Mutex
	file    *File
	// live runs the ways in while Run runs.
	live *ways
	// exit is what is done with each stream, as the file now says.
	exit func(context.Context, net.Conn)
	// started is the file as it was when the server started: the key,
	// the API and the state file are read once.
	started *File
	// version is the program's, for the status; since, when it ran.
	version string
	since   time.Time
	sampler sampler
	// logs, if given (UseLogs), are the log's last lines and its level,
	// for the API; hist, the machine over the last day; restart, if set,
	// starts the program again.
	logs    *Logs
	hist    history
	reality realityWatch
	geo     geoState
	// lwRenewed is when a LightWarp tunnel last got a new account.
	lwMu      sync.Mutex
	lwRenewed time.Time
	restart   func()

	// reports are what clients told of how their ways did; countriesOf
	// tells where they came from.
	reports       reports
	countriesOnce sync.Once
	countriesOf   *geo.Countries
	isps          isps
	// where the machine is, as whereAmI last found it.
	whereMu                     sync.Mutex
	whereAt                     netip.Addr
	whereKnown                  bool
	whereCountry, whereProvider string
	hints                       hintsCache
	// cover is what the ways that speak HTTP show whoever is not a user.
	cover *cover
	// ech is what is known of the ECH of the names ways ask CDNs for.
	ech *echBook
	// machine is the machine's own public address, for links that say it.
	machine machineAddress
	// torrents recognizes BitTorrent, for the rules that block it; trackers are the
	// names of its public trackers.
	torrents *torrents.Guard
	trackers atomic.Pointer[router.Names]
	// udp are the UDP sockets that are open, and whether they send fragments
	// (File.UDPFragmentation).
	udp *udpfrag.Sockets
	// routes are the routing as the relay goes by it, nil where all is reached directly.
	routes atomic.Pointer[routes]
	// quicWays are the outbounds QUIC connections go to. They outlive a change of the
	// file, as the connections do; and so does what observatory, which tries the
	// outbounds, knows of them, and what webhooks told of late.
	quicWays    router.Ways[string]
	observatory *observatory
	webhooks    *webhooks
	// fitted folds the lines on the rules that have a name.
	fitted *logsum.Folder

	// Let's Encrypt as the server asks it for a way's certificate: its
	// directory, the ports it proves the machine on (HTTP, TLS), and what
	// tests need; Let's Encrypt's own when zero.
	acmeCA      string
	acmePorts   []int
	acmeOptions certs.Options
}

// SetVersion tells the server the version of the program it is, which its
// status says. Before Run.
func (s *Server) SetVersion(v string) { s.version = v }

// Open reads a server's configuration file and its key, and makes the
// certificates its TLS inbounds need. logger may be nil.
func Open(path string, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	// A backup that was taken (Restore) is put in place before anything is read.
	waited, err := finishRestore(path)
	if err != nil {
		return nil, err
	}
	f, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := &Server{path: path, dir: filepath.Dir(path), log: logger, now: time.Now, ech: newECHBook()}
	s.key, err = ReadKey(f.keyFile(s.dir))
	if err != nil {
		return nil, err
	}
	s.public, _ = noise.PublicKey(s.key)
	s.book = newBook(s.now)
	s.book.onUsedUp = func(name string) {
		s.log.Info("a user's traffic is used up; their sessions were ended", "user", name)
	}
	if err := s.book.set(f.Users, f.Keyless); err != nil {
		return nil, err
	}
	if err := s.book.load(f.statePath(s.dir)); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	if waited != nil {
		s.book.took(waited)
		if err := s.book.save(f.statePath(s.dir)); err != nil {
			s.log.Warn("what users had used in a backup could not be written; it is taken from it again at the next start", "err", err)
		} else {
			os.RemoveAll(filepath.Join(s.dir, restoreDir))
			s.log.Info("a backup was put in place", "users", len(f.Users), "ways", len(f.Inbounds))
		}
	}
	s.certs = map[string]*certificate{}
	s.udp = &udpfrag.Sockets{}
	if err := s.udp.Never(f.UDPFragmentation == UDPFragmentsNever); err != nil {
		return nil, fmt.Errorf("udp_fragmentation: %w", err)
	}
	s.torrents = torrents.New(s.whoFor, s.isTracker, s.log.With("component", "relay"))
	s.file, s.started = f, f
	s.isps.first = ispsFirst
	if err := s.reports.load(s.reportsPath()); err != nil {
		s.log.Warn("the reports kept could not be read", "err", err)
	}
	routing := s.log.With("component", "routing")
	s.observatory, s.webhooks = newObservatory(routing, s.now), newWebhooks(routing, s.now)
	s.fitted = logsum.New(routing, slog.LevelInfo, "a rule of the routing fitted", ruleSaid)
	exit, rt, err := s.exitFor(f)
	if err != nil {
		return nil, err
	}
	s.exit = exit
	s.route(rt, f)
	s.cover = newCover(s.log.With("component", "cover"), s.now)
	s.cover.set(f.Cover)
	return s, nil
}

// File returns the configuration as the server has it now.
func (s *Server) File() *File {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.file
}

// PublicKey is the server's public key.
func (s *Server) PublicKey() []byte { return s.public }

// exitFor returns what serves streams as f says, and the routing it goes by, nil where all
// is reached directly.
func (s *Server) exitFor(f *File) (func(context.Context, net.Conn), *routes, error) {
	policy := Policy{Ports: f.Exit.AllowPorts, AllowPrivate: f.Exit.AllowPrivate}
	hooks := exitHooks{account: s.accountFor, report: s.reportFor, hints: s.hintsFor, ways: s.waysFor, keep: s.udp.Keep}
	var rt relay.Router
	var r *routes
	if !f.Routing.Plain() {
		var err error
		if r, err = newRoutes(f.Routing, s.dir, s.udp.Keep); err != nil {
			return nil, nil, err
		}
		r.ways, r.who, r.seen, r.told = &s.quicWays, s.askerFor, s.observatory.sight, s.ruleFitted
		rt = r
		if f.Routing.blocksTorrents() {
			hooks.guard = s.torrents.By(r.blocksTorrents)
		}
	}
	return exitHandler(f.Exit.Mode, f.Exit.Upstream, policy, rt, hooks, f.Limits.idle(), f.Exit.PlainNames, s.log), r, nil
}

// route takes the routing of f, made ready, into use.
func (s *Server) route(r *routes, f *File) {
	s.routes.Store(r)
	var tried *plan
	if f.Routing != nil {
		tried, _ = planOf(f.Routing) // which the routing was checked for
	}
	s.observatory.follow(tried)
}

// ruleSaid is how often a line of the log says that a rule with a name fits.
const ruleSaid = 10 * time.Minute

// ruleFitted is told of each connection that a rule with a name or a webhook decides
// (routes.told).
func (s *Server) ruleFitted(ctx context.Context, rule *RoutingRule, q router.Query, outbound string) {
	who := s.askerFor(ctx)
	if rule.RuleTag != "" {
		s.fitted.Add(rule.RuleTag, "rule", rule.RuleTag, "outbound", outbound, "user", who.user)
	}
	if rule.Webhook != nil {
		s.webhooks.fire(rule.Webhook, cmp.Or(who.user, who.device), eventOf(who, q, outbound, s.now()))
	}
}

func (s *Server) accountFor(ctx context.Context) (relay.Account, bool) {
	p, ok := session.PassOf(ctx)
	if !ok {
		return relay.Account{}, false
	}
	return s.book.accountOf(p)
}

// waysFor returns the link of the stream's user, as the ways are now, ""
// where they are those of tag (config.WaysTag): for a client connected with
// an older link to take them up.
func (s *Server) waysFor(ctx context.Context, tag []byte) (string, error) {
	a, ok := s.accountFor(ctx)
	if !ok || a.Name == "" {
		return "", &transport.DialError{Code: transport.DialNotAllowed}
	}
	p, err := s.userProfile(a.Name)
	if err != nil {
		return "", err
	}
	if bytes.Equal(config.WaysTag(p.Chains), tag) {
		return "", nil
	}
	return config.EncodeLink(p)
}

// handle passes a stream to the exit the file now names.
func (s *Server) handle(ctx context.Context, stream net.Conn) {
	s.mu.Lock()
	exit := s.exit
	s.mu.Unlock()
	exit(ctx, stream)
}

// Reload reads the configuration file again. Users, the keyless clients,
// the exit and the ways in take effect at once; the key, the API and the
// state file only when the server is started again, and it says so.
func (s *Server) Reload() error {
	s.editing.Lock()
	defer s.editing.Unlock()
	f, err := ReadFile(s.path)
	if err != nil {
		return err
	}
	return s.apply(f)
}

// apply makes f the server's configuration.
func (s *Server) apply(f *File) error {
	exit, rt, err := s.exitFor(f)
	if err != nil {
		return err
	}
	if err := s.udp.Never(f.UDPFragmentation == UDPFragmentsNever); err != nil {
		return fmt.Errorf("udp_fragmentation: %w", err)
	}
	if err := s.book.set(f.Users, f.Keyless); err != nil {
		s.udp.Never(s.File().UDPFragmentation == UDPFragmentsNever)
		return err
	}
	s.mu.Lock()
	if s.logs != nil && s.file != nil && f.Log != s.file.Log {
		s.logs.SetLevel(f.LogLevel())
	}
	if s.logs != nil && s.file != nil && f.LogMax != s.file.LogMax {
		s.logs.SetFileMax(int64(f.LogMax) << 20)
	}
	s.file = f
	s.exit = exit
	started := s.started
	live := s.live
	s.mu.Unlock()
	s.route(rt, f)
	if s.cover != nil {
		s.cover.set(f.Cover)
	}
	if live != nil {
		// The ways in as the file has them now: those gone or changed
		// stop, those new or changed start, the others go on.
		live.apply(f)
		s.ech.again()
	}
	if !sameStart(started, f) {
		s.log.Warn("the key, the API or the state file changed in the file: they take effect when the server is started again")
	}
	return nil
}

// sameStart reports whether a and b agree on what is read only when the
// server starts.
func sameStart(a, b *File) bool {
	x, _ := (&File{KeyFile: a.KeyFile, API: a.API, State: a.State}).Marshal()
	y, _ := (&File{KeyFile: b.KeyFile, API: b.API, State: b.State}).Marshal()
	return string(x) == string(y)
}

// change applies edit to a copy of the configuration, writes it to the
// file and takes it into use.
func (s *Server) change(edit func(f *File) error) (*File, error) {
	s.editing.Lock()
	defer s.editing.Unlock()
	s.mu.Lock()
	cur := s.file
	s.mu.Unlock()
	data, err := cur.Marshal()
	if err != nil {
		return nil, err
	}
	f, err := ParseFile(data)
	if err != nil {
		return nil, err
	}
	if err := edit(f); err != nil {
		return nil, err
	}
	if err := f.WriteFile(s.path); err != nil {
		return nil, err
	}
	return f, s.apply(f)
}

// Run serves every inbound, and the management API, until ctx is
// cancelled; then it writes what users have used and returns. A way in
// that cannot listen does not keep the others, or the API, from being
// served: it is said, shown in the status, and tried again every
// apiRetryEvery. The ways in change as the file does.
func (s *Server) Run(ctx context.Context) error {
	hostdns.Install()
	s.giveRules()
	f := s.File()
	s.since = s.now()
	go s.readTrackers()
	// One keeper of sessions for every way in: a client whose way is
	// lost takes its session up again over any of them.
	cfg := session.ServerConfig{PrivateKey: s.key, Gate: s.book.gate, Logger: s.log.With("component", "session"), Sessions: session.NewSessions(), MostStreams: func() int { return s.File().Limits.Streams }}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.observatory.run(ctx)
	type closer interface{ Close() error }
	var opened []closer
	fail := func(err error) error {
		for _, c := range opened {
			c.Close()
		}
		return err
	}
	live := &ways{s: s, ctx: ctx, cfg: cfg, by: map[string]*running{}}
	s.mu.Lock()
	s.live = live
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.live = nil
		s.mu.Unlock()
		live.stopAll()
	}()
	histPath := filepath.Join(filepath.Dir(f.statePath(s.dir)), HistoryFile)
	if err := s.hist.load(histPath, s.now()); err != nil {
		s.log.Warn("the machine's history could not be read", "file", histPath, "err", err)
	}
	histDone := make(chan struct{})
	go func() {
		defer close(histDone)
		s.hist.run(ctx, s.onlineDevices, histPath)
	}()
	defer func() {
		cancel()
		<-histDone
	}()
	// The log in a file beside the state, of a size the file says.
	if s.logs != nil {
		path := filepath.Join(filepath.Dir(f.statePath(s.dir)), "novra-server.log")
		if err := s.logs.ToFile(path, int64(f.LogMax)<<20); err != nil {
			s.log.Warn("the log is not written to a file", "file", path, "err", err)
		} else {
			defer s.logs.Close()
		}
	}
	live.apply(f)
	var starts []func() error
	starts = append(starts, func() error {
		t := time.NewTicker(apiRetryEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
				live.retry()
			}
		}
	})
	starts = append(starts, func() error {
		s.ech.run(ctx, func() []string { return cdnNames(s.File()) }, func(st ECHStatus) {
			s.log.Info("the ECH of a name asked of a CDN", "name", st.Name, "state", st.State, "seen on the way", st.Public)
		})
		return nil
	})
	if f.API != nil {
		var apiTLS *tls.Config
		over := "HTTP"
		if f.API.TLS {
			cfg, pin, err := APITLS(s.dir, f.API)
			if err != nil {
				return fail(fmt.Errorf("api: its certificate: %w", err))
			}
			apiTLS, over = cfg, "HTTPS, pin "+pin
		}
		srv := &http.Server{Handler: s.api(f.API.Token), ReadHeaderTimeout: 10 * time.Second}
		serve := func(ln net.Listener) error {
			if apiTLS != nil {
				ln = tls.NewListener(ln, apiTLS)
			}
			s.log.Info("management API", "listen", ln.Addr().String(), "over", over)
			stop := context.AfterFunc(ctx, func() {
				shut, done := context.WithTimeout(context.Background(), 5*time.Second)
				defer done()
				srv.Shutdown(shut)
			})
			defer stop()
			if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}
		ln, err := net.Listen("tcp", f.API.Listen)
		switch {
		case err == nil:
			opened = append(opened, ln)
			starts = append(starts, func() error { return serve(ln) })
		default:
			// Something else has the address: the ways are served all
			// the same, and the API comes up once the address is free.
			s.log.Error("the management API cannot listen; the ways are served without it, and it is tried again every 30 s: give it another address (api.listen)",
				"listen", f.API.Listen, "err", err)
			starts = append(starts, func() error {
				t := time.NewTicker(apiRetryEvery)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return nil
					case <-t.C:
					}
					ln, err := net.Listen("tcp", f.API.Listen)
					if err == nil {
						return serve(ln)
					}
				}
			})
		}
	}
	// Certificates the server got from Let's Encrypt are renewed by it,
	// those it gets while it runs too.
	starts = append(starts, func() error {
		certs.Keep(ctx, filepath.Join(s.dir, CertsDir), s.acmeOptions, s.log.With("component", "certs"))
		return nil
	})
	// LightWarp's tunnels, given new accounts when due.
	starts = append(starts, func() error {
		s.keepLightWarp(ctx)
		return nil
	})
	// The routing's lists, downloaded again when due.
	starts = append(starts, func() error {
		s.keepGeo(ctx)
		return nil
	})
	// The reality ways' targets, checked now and then.
	starts = append(starts, func() error {
		s.keepRealityWatch(ctx)
		return nil
	})
	// The list of networks, for the provider in reports and hints.
	starts = append(starts, func() error {
		s.keepISPs(ctx)
		return nil
	})
	state := f.statePath(s.dir)
	starts = append(starts, func() error {
		t := time.NewTicker(saveEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
				s.book.expire()
				s.tidyGuessers()
				if err := s.book.save(state); err != nil {
					s.log.Warn("what users have used could not be written", "file", state, "err", err)
				}
				if err := s.reports.save(s.reportsPath()); err != nil {
					s.log.Warn("the reports could not be written", "err", err)
				}
			}
		}
	})

	errs := make(chan error, len(starts))
	var wg sync.WaitGroup
	for _, start := range starts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := start(); err != nil {
				errs <- err
			}
			cancel()
		}()
	}
	wg.Wait()
	close(errs)
	var all []error
	for err := range errs {
		all = append(all, err)
	}
	s.book.changed.Store(true)
	if err := s.book.save(state); err != nil {
		all = append(all, fmt.Errorf("state: %w", err))
	}
	if err := s.reports.save(s.reportsPath()); err != nil {
		s.log.Warn("the reports could not be written", "err", err)
	}
	return errors.Join(all...)
}

// LogLevel is the level the file's "log" names.
func (f *File) LogLevel() slog.Level {
	level, _ := levelOf(f.Log)
	return level
}

// UseLogs gives the server the log's keeper its logger writes through:
// the API then shows the log, and changes its level.
func (s *Server) UseLogs(l *Logs) { s.logs = l }

// SetRestart gives the server a way to start its program again (as
// systemd does when the program ends): the API then offers it.
func (s *Server) SetRestart(restart func()) { s.restart = restart }
