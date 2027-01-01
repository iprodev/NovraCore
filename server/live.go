// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/rtc"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/udpsrc"
)

// The ways in run each on its own: one that is added, changed or taken
// away starts or stops without the others, and without the server being
// started again; one that cannot listen is said, and tried again, while
// the rest are served.

// running is one way in as it runs.
type running struct {
	in      Inbound
	cancel  context.CancelFunc
	done    chan struct{}
	closers []io.Closer

	mu sync.Mutex
	// err is why it does not serve; nil while it does.
	err error
}

func (r *running) failed() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// ways runs the ways in of the server's file.
type ways struct {
	s   *Server
	ctx context.Context
	cfg session.ServerConfig

	mu sync.Mutex
	by map[string]*running // by wayKey
	// most is how many connections a device may have over each way that has such a bound.
	most atomic.Pointer[map[string]int]
}

// wayKey is a way in as it is written: two ways are the same way when
// nothing of them differs.
func wayKey(in Inbound) string {
	in.Direct = nil                   // followed as the way runs (Server.itselfZones)
	in.HTTP3First = nil               // for the links alone
	in.BlockAfter, in.BlockFor = 0, 0 // followed too (Server.followGuessers)
	in.DeviceConnections = 0          // and this (ways.apply)
	b, _ := json.Marshal(in)
	return string(b)
}

// stopWait bounds the wait for a way that stops to let its port go.
const stopWait = 5 * time.Second

// apply makes the ways that run those of f: those no longer in it stop,
// first, so that their ports are free; those new start; those that failed
// are tried again; the others go on as they are.
func (w *ways) apply(f *File) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.s.followGuessers(f)
	want, most := map[string]bool{}, map[string]int{}
	for _, in := range f.Inbounds {
		if !in.Disabled {
			want[wayKey(in)] = true
			most[wayKey(in)] = in.DeviceConnections
		}
	}
	w.most.Store(&most)
	for k, r := range w.by {
		if !want[k] {
			w.stop(r)
			delete(w.by, k)
		}
	}
	for _, in := range f.Inbounds {
		if in.Disabled {
			continue
		}
		k := wayKey(in)
		if r := w.by[k]; r != nil && r.failed() == nil {
			continue
		}
		w.by[k] = w.start(in)
	}
}

// retry starts again the ways that failed.
func (w *ways) retry() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, r := range w.by {
		if r.failed() != nil {
			again := w.start(r.in)
			if again.failed() == nil {
				w.s.log.Info("a way in that could not start serves now", "way", r.in.Type, "listen", r.in.listen())
			}
			w.by[k] = again
		}
	}
}

// stopAll stops every way.
func (w *ways) stopAll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, r := range w.by {
		w.stop(r)
		delete(w.by, k)
	}
}

// start starts one way; what comes back says whether it serves. Under mu.
func (w *ways) start(in Inbound) *running {
	ctx, cancel := context.WithCancel(w.ctx)
	r := &running{in: in, cancel: cancel, done: make(chan struct{})}
	cfg := w.cfg
	cfg.Way, cfg.Port = in.Type, in.port()
	cfg.Name = wayName(in)
	cfg.OverDNS = in.Type == InboundDNS
	key := wayKey(in)
	cfg.DeviceConns = func() int { return (*w.most.Load())[key] }
	serve, closers, err := w.s.open(ctx, in, cfg)
	if err != nil {
		cancel()
		close(r.done)
		r.err = err
		w.s.log.Error("a way in cannot start; the others are served, and it is tried again every 30 s", "way", in.Type, "listen", in.listen(), "err", err)
		return r
	}
	r.closers = closers
	go func() {
		defer close(r.done)
		err := serve()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("it stopped")
		}
		w.s.log.Error("a way in stopped; it is tried again", "way", in.Type, "listen", in.listen(), "err", err)
		for _, c := range r.closers {
			c.Close()
		}
		r.mu.Lock()
		r.err = err
		r.mu.Unlock()
	}()
	return r
}

// stop stops one way and waits, a while, for its port to be let go.
func (w *ways) stop(r *running) {
	r.cancel()
	for _, c := range r.closers {
		c.Close()
	}
	select {
	case <-r.done:
	case <-time.After(stopWait):
		w.s.log.Warn("a way in took long to stop", "way", r.in.Type, "listen", r.in.listen())
	}
}

// state says how a way in of the file fares: "serving", "failed" with
// why, "off", or "" where the server does not run.
func (w *ways) state(in Inbound) (string, string) {
	if in.Disabled {
		return "off", ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.by[wayKey(in)]
	if r == nil {
		return "", ""
	}
	if err := r.failed(); err != nil {
		return "failed", err.Error()
	}
	return "serving", ""
}

// open listens for one way in and returns what serves it until ctx ends,
// and what to close to let its port go.
func (s *Server) open(ctx context.Context, in Inbound, cfg session.ServerConfig) (func() error, []io.Closer, error) {
	var cert *certificate
	if in.hasCertificate() {
		c, err := s.certFor(in)
		if err != nil {
			return nil, nil, fmt.Errorf("its certificate: %w", err)
		}
		cert = c
	}
	switch in.Type {
	case InboundDNS:
		zone, _ := dnswire.ParseZone(in.Zone)
		conn, err := s.listenUDP(ctx, in.listen())
		if err != nil {
			return nil, nil, err
		}
		ln, err := net.Listen("tcp", in.listen())
		if err != nil {
			conn.Close()
			return nil, nil, err
		}
		s.log.Info("serving DNS", "zone", zone.String(), "listen", conn.LocalAddr().String())
		all, client := in.twinMemory()
		return func() error {
			return serveDNS(ctx, zone, s.itselfZones(in), udpsrc.New(conn), ln, all, client, cfg, s.handle, s.log)
		}, []io.Closer{conn, ln}, nil
	case InboundTLS:
		ln, cc, err := listenTCP(in.listen(), s.log)
		if err != nil {
			return nil, nil, err
		}
		t := &tlsInbound{config: cert.config, session: cfg, handle: s.handle, decoy: in.Decoy, cover: s.cover.handler(true), log: s.log.With("component", "tls")}
		s.log.Info("serving TLS", "listen", ln.Addr().String(), "name", in.Name, "congestion", ccName(cc))
		return func() error { return t.serve(ctx, ln) }, []io.Closer{ln}, nil
	case InboundReality:
		ln, cc, err := listenTCP(in.listen(), s.log)
		if err != nil {
			return nil, nil, err
		}
		r, err := newRealityInbound(in, s.key, cfg, s.handle, s.log.With("component", "reality"))
		if err != nil {
			ln.Close()
			return nil, nil, err
		}
		s.log.Info("serving reality", "listen", ln.Addr().String(), "target", in.Target, "names", in.realityNames(), "congestion", ccName(cc))
		return func() error { return r.serve(ctx, ln) }, []io.Closer{ln}, nil
	case InboundCDN:
		ln, cc, err := listenTCP(in.listen(), s.log)
		if err != nil {
			return nil, nil, err
		}
		c := &cdnInbound{path: in.Path, decoy: in.Decoy, acme: filepath.Join(s.dir, AcmeWebroot), session: cfg, handle: s.handle, log: s.log.With("component", "cdn")}
		if cert != nil {
			c.tls = cert.config
		}
		c.cover = s.cover.handler(c.tls != nil)
		s.log.Info("serving CDN", "listen", ln.Addr().String(), "host", in.Host, "tls", c.tls != nil, "congestion", ccName(cc))
		return func() error { return c.serve(ctx, ln) }, []io.Closer{ln}, nil
	case InboundXHTTP:
		ln, cc, err := listenTCP(in.listen(), s.log)
		if err != nil {
			return nil, nil, err
		}
		x := &xhttpInbound{path: in.Path, decoy: in.Decoy, acme: filepath.Join(s.dir, AcmeWebroot), session: cfg, handle: s.handle, log: s.log.With("component", "xhttp")}
		if cert != nil {
			x.tls = cert.config
		}
		x.cover = s.cover.handler(x.tls != nil)
		closers := []io.Closer{ln}
		if in.servesH3() && x.tls != nil {
			// HTTP/3 on the same port, over UDP.
			pc, err := s.listenUDP(ctx, in.listen())
			if err != nil {
				ln.Close()
				return nil, nil, fmt.Errorf("HTTP/3: %w", err)
			}
			x.h3, x.altPort = pc, ln.Addr().(*net.TCPAddr).Port
			if a, err := in.address(); err == nil && a.Port() != 0 {
				x.altPort = int(a.Port())
			}
			closers = append(closers, pc)
		}
		s.log.Info("serving XHTTP", "listen", ln.Addr().String(), "path", in.Path, "tls", x.tls != nil, "http3", x.h3 != nil, "congestion", ccName(cc))
		return func() error { return x.serve(ctx, ln) }, closers, nil
	case InboundSSH:
		key, err := s.sshHostKey()
		if err != nil {
			return nil, nil, fmt.Errorf("the SSH host key: %w", err)
		}
		ln, cc, err := listenTCP(in.listen(), s.log)
		if err != nil {
			return nil, nil, err
		}
		x := newSSHInbound(in, key, s.guessersOf(in), cfg, s.handle, s.log.With("component", "ssh"))
		s.log.Info("serving SSH", "listen", ln.Addr().String(), "host key", ssh.FingerprintSHA256(key.PublicKey()), "congestion", ccName(cc))
		return func() error { return x.serve(ctx, ln) }, []io.Closer{ln}, nil
	case InboundScrambled:
		ln, cc, err := listenTCP(in.listen(), s.log)
		if err != nil {
			return nil, nil, err
		}
		x := newScrambledInbound(in, cfg, s.handle, s.now, s.log.With("component", "scrambled"))
		s.log.Info("serving scrambled TCP", "listen", ln.Addr().String(), "congestion", ccName(cc))
		return func() error { return x.serve(ctx, ln) }, []io.Closer{ln}, nil
	case InboundWebRTC:
		rc, err := s.webrtcCertificate()
		if err != nil {
			return nil, nil, fmt.Errorf("the WebRTC certificate: %w", err)
		}
		pc, err := s.listenUDP(ctx, in.listen())
		if err != nil {
			return nil, nil, err
		}
		behind := func(from net.Addr) (netip.AddrPort, bool) { return s.relayed.behind(from, isLocal) }
		w := newWebRTCInbound(in, rc, cfg, s.handle, behind, s.log.With("component", "webrtc"))
		s.log.Info("serving WebRTC", "listen", pc.LocalAddr().String(), "fingerprint", rtc.Fingerprint(rc.Certificate[0]))
		return func() error { return w.serve(ctx, udpsrc.New(pc)) }, []io.Closer{pc}, nil
	case InboundTURN:
		pc, err := s.listenUDP(ctx, in.listen())
		if err != nil {
			return nil, nil, err
		}
		ln, err := net.Listen("tcp", in.listen())
		if err != nil {
			pc.Close()
			return nil, nil, err
		}
		t, err := newTURNInbound(in, s.File(), udpsrc.Remembering(udpsrc.New(pc)), ln, &s.relayed, s.udp.Keep, s.log.With("component", "turn"))
		if err != nil {
			pc.Close()
			ln.Close()
			return nil, nil, err
		}
		s.log.Info("serving TURN", "listen", pc.LocalAddr().String(), "relay ports", in.Ports, "peers", in.Peers)
		return func() error {
			<-ctx.Done()
			return nil
		}, []io.Closer{t.server}, nil
	case InboundQUIC:
		socks, err := listenQUIC(ctx, in, s.udp.Keep)
		if err != nil {
			return nil, nil, err
		}
		tlsConf := cert.config.Clone()
		tlsConf.NextProtos, tlsConf.MinVersion = []string{"h3"}, tls.VersionTLS13
		cfg.SmallFirst = in.Obfs != ""
		q := &quicInbound{tls: tlsConf, obfs: in.Obfs, session: cfg, handle: s.handle, log: s.log.With("component", "quic")}
		s.log.Info("serving QUIC", "listen", socks.LocalAddr().String(), "ports", in.Ports, "obfs", in.Obfs != "")
		return func() error { return q.serve(ctx, socks) }, []io.Closer{socks}, nil
	}
	return nil, nil, fmt.Errorf("there is no way in of type %q", in.Type)
}

// certKey is what a way's certificate is made from.
func certKey(in Inbound) string {
	return in.Certificate + "\x00" + in.CertificateKey + "\x00" + in.Name
}

// certFor returns the certificate of a way in, made or read the first
// time it is asked for.
func (s *Server) certFor(in Inbound) (*certificate, error) {
	s.certMu.Lock()
	defer s.certMu.Unlock()
	k := certKey(in)
	if c := s.certs[k]; c != nil {
		return c, nil
	}
	c, err := loadCertificate(in, s.dir, filepath.Dir(s.File().statePath(s.dir)))
	if err != nil {
		return nil, err
	}
	s.certs[k] = c
	return c, nil
}

// sshHostKey returns the host key of the SSH ways, made or read the
// first time it is asked for.
func (s *Server) sshHostKey() (ssh.Signer, error) {
	s.certMu.Lock()
	defer s.certMu.Unlock()
	if s.sshKey != nil {
		return s.sshKey, nil
	}
	key, err := sshHostKey(s.dir)
	if err != nil {
		return nil, err
	}
	s.sshKey = key
	return key, nil
}

// wayState says how a way in of the file fares (ways.state).
func (s *Server) wayState(in Inbound) (string, string) {
	s.mu.Lock()
	live := s.live
	s.mu.Unlock()
	if live == nil {
		if in.Disabled {
			return "off", ""
		}
		return "", ""
	}
	return live.state(in)
}

// wayName is how the log names a way in: its kind and port, as
// "reality:8443", which tells two ways of one kind apart.
func wayName(in Inbound) string {
	if _, port, err := net.SplitHostPort(in.listen()); err == nil && port != "" {
		return in.Type + ":" + port
	}
	return in.Type
}
