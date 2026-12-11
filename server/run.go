// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iprodev/novracore/certs"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/session"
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
	now  func() time.Time

	key    []byte
	public []byte
	book   *book
	certs  map[int]*certificate // by inbound index
	// sshKey is the host key of the SSH inbounds, if there are any.
	sshKey ssh.Signer

	mu   sync.Mutex
	file *File
	// exit is what is done with each stream, as the file now says.
	exit func(context.Context, net.Conn)
	// started is the file as it was when the server started: inbounds
	// and the key are read once.
	started *File
	// version is the program's, for the status; since, when it ran.
	version string
	since   time.Time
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
	f, err := ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := &Server{path: path, dir: filepath.Dir(path), log: logger, now: time.Now}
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
	s.certs = map[int]*certificate{}
	for i, in := range f.Inbounds {
		if in.Disabled || !in.hasCertificate() {
			continue
		}
		c, err := loadCertificate(in, s.dir, filepath.Dir(f.statePath(s.dir)))
		if err != nil {
			return nil, fmt.Errorf("inbounds[%d]: certificate: %w", i, err)
		}
		s.certs[i] = c
	}
	for _, in := range f.Inbounds {
		if !in.Disabled && in.Type == InboundSSH && s.sshKey == nil {
			key, err := sshHostKey(s.dir)
			if err != nil {
				return nil, fmt.Errorf("the SSH host key: %w", err)
			}
			s.sshKey = key
		}
	}
	s.file, s.started = f, f
	if s.exit, err = s.exitFor(f); err != nil {
		return nil, err
	}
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

func (s *Server) exitFor(f *File) (func(context.Context, net.Conn), error) {
	policy := Policy{Ports: f.Exit.AllowPorts, AllowPrivate: f.Exit.AllowPrivate}
	var rt relay.Router
	if f.Routing != nil {
		r, err := newRoutes(f.Routing, s.dir)
		if err != nil {
			return nil, err
		}
		rt = r
	}
	return exitHandler(f.Exit.Mode, f.Exit.Upstream, policy, rt, s.accountFor, s.log), nil
}

func (s *Server) accountFor(ctx context.Context) (relay.Account, bool) {
	p, ok := session.PassOf(ctx)
	if !ok {
		return relay.Account{}, false
	}
	return s.book.accountOf(p)
}

// handle passes a stream to the exit the file now names.
func (s *Server) handle(ctx context.Context, stream net.Conn) {
	s.mu.Lock()
	exit := s.exit
	s.mu.Unlock()
	exit(ctx, stream)
}

// Reload reads the configuration file again. Users, the keyless clients
// and the exit take effect at once; the key and the inbounds only when
// the server is started again, and it says so.
func (s *Server) Reload() error {
	f, err := ReadFile(s.path)
	if err != nil {
		return err
	}
	return s.apply(f)
}

// apply makes f the server's configuration.
func (s *Server) apply(f *File) error {
	exit, err := s.exitFor(f)
	if err != nil {
		return err
	}
	if err := s.book.set(f.Users, f.Keyless); err != nil {
		return err
	}
	s.mu.Lock()
	s.file = f
	s.exit = exit
	started := s.started
	s.mu.Unlock()
	if !sameInbounds(started, f) {
		s.log.Warn("the key, the inbounds or the API changed in the file: they take effect when the server is started again")
	}
	return nil
}

func sameInbounds(a, b *File) bool {
	x, _ := (&File{KeyFile: a.KeyFile, Inbounds: a.Inbounds, API: a.API, State: a.State}).Marshal()
	y, _ := (&File{KeyFile: b.KeyFile, Inbounds: b.Inbounds, API: b.API, State: b.State}).Marshal()
	return string(x) == string(y)
}

// change applies edit to a copy of the configuration, writes it to the
// file and takes it into use.
func (s *Server) change(edit func(f *File) error) (*File, error) {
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
// cancelled; then it writes what users have used and returns. It stops at
// once if an inbound cannot listen.
func (s *Server) Run(ctx context.Context) error {
	hostdns.Install()
	f := s.started
	s.since = s.now()
	// One keeper of sessions for every way in: a client whose way is
	// lost takes its session up again over any of them.
	cfg := session.ServerConfig{PrivateKey: s.key, Gate: s.book.gate, Logger: s.log.With("component", "session"), Sessions: session.NewSessions()}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type closer interface{ Close() error }
	var opened []closer
	fail := func(err error) error {
		for _, c := range opened {
			c.Close()
		}
		return err
	}
	var starts []func() error
	for i, in := range f.Inbounds {
		if in.Disabled {
			continue
		}
		switch in.Type {
		case InboundDNS:
			zone, _ := dnswire.ParseZone(in.Zone)
			conn, err := net.ListenPacket("udp", in.listen())
			if err != nil {
				return fail(fmt.Errorf("dns inbound: %w", err))
			}
			opened = append(opened, conn)
			ln, err := net.Listen("tcp", in.listen())
			if err != nil {
				return fail(fmt.Errorf("dns inbound: %w", err))
			}
			opened = append(opened, ln)
			s.log.Info("serving DNS", "zone", zone.String(), "listen", conn.LocalAddr().String())
			starts = append(starts, func() error { return serveDNS(ctx, zone, conn, ln, cfg, s.handle, s.log) })
		case InboundTLS:
			ln, err := listenTLS(in)
			if err != nil {
				return fail(err)
			}
			opened = append(opened, ln)
			t := &tlsInbound{config: s.certs[i].config, session: cfg, handle: s.handle, decoy: in.Decoy, log: s.log.With("component", "tls")}
			s.log.Info("serving TLS", "listen", ln.Addr().String(), "name", in.Name)
			starts = append(starts, func() error { return t.serve(ctx, ln) })
		case InboundReality:
			ln, err := net.Listen("tcp", in.listen())
			if err != nil {
				return fail(fmt.Errorf("reality inbound: %w", err))
			}
			opened = append(opened, ln)
			r, err := newRealityInbound(in, s.key, cfg, s.handle, s.log.With("component", "reality"))
			if err != nil {
				return fail(err)
			}
			s.log.Info("serving reality", "listen", ln.Addr().String(), "target", in.Target, "names", in.realityNames())
			starts = append(starts, func() error { return r.serve(ctx, ln) })
		case InboundCDN:
			ln, err := net.Listen("tcp", in.listen())
			if err != nil {
				return fail(fmt.Errorf("cdn inbound: %w", err))
			}
			opened = append(opened, ln)
			c := &cdnInbound{path: in.Path, decoy: in.Decoy, session: cfg, handle: s.handle, log: s.log.With("component", "cdn")}
			if cert := s.certs[i]; cert != nil {
				c.tls = cert.config
			}
			s.log.Info("serving CDN", "listen", ln.Addr().String(), "host", in.Host, "tls", c.tls != nil)
			starts = append(starts, func() error { return c.serve(ctx, ln) })
		case InboundXHTTP:
			ln, err := net.Listen("tcp", in.listen())
			if err != nil {
				return fail(fmt.Errorf("xhttp inbound: %w", err))
			}
			opened = append(opened, ln)
			x := &xhttpInbound{path: in.Path, decoy: in.Decoy, session: cfg, handle: s.handle, log: s.log.With("component", "xhttp")}
			if cert := s.certs[i]; cert != nil {
				x.tls = cert.config
			}
			s.log.Info("serving XHTTP", "listen", ln.Addr().String(), "host", in.Host, "tls", x.tls != nil)
			starts = append(starts, func() error { return x.serve(ctx, ln) })
		case InboundSSH:
			ln, err := net.Listen("tcp", in.listen())
			if err != nil {
				return fail(fmt.Errorf("ssh inbound: %w", err))
			}
			opened = append(opened, ln)
			x := newSSHInbound(in, s.sshKey, cfg, s.handle, s.log.With("component", "ssh"))
			s.log.Info("serving SSH", "listen", ln.Addr().String(), "host key", ssh.FingerprintSHA256(s.sshKey.PublicKey()))
			starts = append(starts, func() error { return x.serve(ctx, ln) })
		case InboundQUIC:
			socks, err := listenQUIC(ctx, in)
			if err != nil {
				return fail(fmt.Errorf("quic inbound: %w", err))
			}
			opened = append(opened, socks)
			tlsConf := s.certs[i].config.Clone()
			tlsConf.NextProtos, tlsConf.MinVersion = []string{"h3"}, tls.VersionTLS13
			q := &quicInbound{tls: tlsConf, obfs: in.Obfs, session: cfg, handle: s.handle, log: s.log.With("component", "quic")}
			s.log.Info("serving QUIC", "listen", socks.LocalAddr().String(), "ports", in.Ports, "obfs", in.Obfs != "")
			starts = append(starts, func() error { return q.serve(ctx, socks) })
		}
	}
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
	// Certificates the server got from Let's Encrypt are renewed by it.
	if dir := filepath.Join(s.dir, CertsDir); hasCertificates(dir) {
		starts = append(starts, func() error {
			certs.Keep(ctx, dir, certs.Options{}, s.log.With("component", "certs"))
			return nil
		})
	}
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
				if err := s.book.save(state); err != nil {
					s.log.Warn("what users have used could not be written", "file", state, "err", err)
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
	return errors.Join(all...)
}

// LogLevel is the level the file's "log" names.
func (f *File) LogLevel() slog.Level {
	switch f.Log {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	}
	return slog.LevelInfo
}
