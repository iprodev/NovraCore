// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/reality"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

const (
	// realityWindow is how far a client's clock may be from the server's.
	realityWindow = 10 * time.Minute
	// realityKept bounds the notes remembered against replays.
	realityKept = 1 << 17
)

// realityInbound serves sessions inside TLS whose handshake is a browser's
// for the name of a real site, the target; everything that is not a
// client's hello goes to the target, which answers as itself.
type realityInbound struct {
	key     *ecdh.PrivateKey
	names   map[string]bool
	target  string
	cert    *ecdsa.PrivateKey
	session session.ServerConfig
	handle  func(context.Context, net.Conn)
	seen    *replays
	log     *slog.Logger
	now     func() time.Time

	// What the site answers with, by name (siteShape).
	shapesMu sync.Mutex
	shapes   map[string]*siteShape
}

// siteShape is what the real site answers a browser with, where anyone on
// the way sees it: the key exchange of its ServerHello, which is not
// encrypted, and what it speaks over the connection (ALPN). The server
// answers its clients the same way, so that it is not a site that answers
// as the real one never does. Learned by asking the site, as a browser
// would, and asked again after shapeFresh.
type siteShape struct {
	curve   tls.CurveID // 0: not known
	alpn    string      // "": the site names none
	known   bool
	at      time.Time
	tried   time.Time // when it was last asked
	asking  bool
	waiters chan struct{}
}

const (
	shapeFresh = 30 * time.Minute
	// shapeRetry: a site that could not be asked is not asked again for
	// this long.
	shapeRetry = time.Minute
	// shapeWait is the longest a client's handshake waits for the site
	// to be asked the first time.
	shapeWait = 3 * time.Second
)

func newRealityInbound(in Inbound, key []byte, cfg session.ServerConfig, handle func(context.Context, net.Conn), log *slog.Logger) (*realityInbound, error) {
	priv, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		return nil, err
	}
	cert, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, n := range in.realityNames() {
		names[n] = true
	}
	return &realityInbound{
		key: priv, names: names, target: in.Target, cert: cert, session: cfg, handle: handle,
		seen: newReplays(realityWindow, realityKept), log: log, now: time.Now, shapes: map[string]*siteShape{},
	}, nil
}

func (r *realityInbound) serve(ctx context.Context, ln net.Listener) error {
	// The site is asked before the first client comes.
	for name := range r.names {
		go r.shapeOf(ctx, name)
	}
	return acceptLoop(ctx, ln, r.conn)
}

// acceptLoop accepts connections until ctx is done, each served by conn.
func acceptLoop(ctx context.Context, ln net.Listener, conn func(context.Context, net.Conn)) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn(ctx, c)
		}()
	}
}

func (r *realityInbound) conn(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	read, hello, err := reality.ReadHello(raw)
	var authKey []byte
	if err == nil {
		authKey = r.authenticate(hello)
	}
	if authKey == nil {
		if len(read) == 0 {
			return
		}
		raw.SetDeadline(time.Time{})
		r.toTarget(ctx, raw, read)
		return
	}
	front := &prefixed{Conn: raw, r: io.MultiReader(bytes.NewReader(read), raw)}
	conn := tls.Server(front, r.tlsConfig(authKey, hello.ServerName, r.shapeOf(ctx, hello.ServerName)))
	if err := conn.HandshakeContext(ctx); err != nil {
		r.log.Debug("TLS handshake", "err", err)
		return
	}
	secured, err := session.Handshake(conn, r.session)
	if err != nil {
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			r.log.Debug("refused", "reason", refused.Reason)
		}
		return
	}
	conn.SetDeadline(time.Time{})
	session.Run(ctx, secured, r.session, r.handle)
}

// authenticate returns the key a client's hello was sealed with, or nil
// for a hello that is not a client's: another name, a note that does not
// open, a time too far off, or a note seen before.
func (r *realityInbound) authenticate(h *reality.Hello) []byte {
	if !r.names[h.ServerName] || len(h.SessionID) != reality.SessionIDSize {
		return nil
	}
	for _, share := range h.X25519Shares() {
		pub, err := ecdh.X25519().NewPublicKey(share)
		if err != nil {
			continue
		}
		shared, err := r.key.ECDH(pub)
		if err != nil {
			continue
		}
		key, err := reality.AuthKey(shared, h.Random)
		if err != nil {
			continue
		}
		at, err := reality.Open(h.Raw, h.Random, key)
		if err != nil {
			continue
		}
		if d := r.now().Sub(at); d > realityWindow || d < -realityWindow {
			r.log.Debug("a client's clock is too far off", "by", d.String())
			return nil
		}
		if !r.seen.first(h.SessionID, r.now()) {
			r.log.Debug("a hello seen before")
			return nil
		}
		return key
	}
	return nil
}

// tlsConfig answers a client whose hello opened: with a certificate for
// the name it asked, whose serial only the server could make, and with the
// key exchange and the protocol the site answers with, where they are
// known.
func (r *realityInbound) tlsConfig(authKey []byte, name string, shape siteShape) *tls.Config {
	protos := []string{"h2", "http/1.1"}
	var curves []tls.CurveID
	if shape.known {
		protos = nil
		if shape.alpn != "" {
			protos = []string{shape.alpn}
		}
		if shape.curve != 0 {
			curves = []tls.CurveID{shape.curve}
		}
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       protos,
		CurvePreferences: curves,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			spki, err := x509.MarshalPKIXPublicKey(&r.cert.PublicKey)
			if err != nil {
				return nil, err
			}
			now := r.now()
			tmpl := &x509.Certificate{
				SerialNumber: reality.CertSerial(authKey, spki),
				Subject:      pkix.Name{CommonName: name},
				DNSNames:     []string{name},
				NotBefore:    now.Add(-24 * time.Hour),
				NotAfter:     now.AddDate(0, 3, 0),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &r.cert.PublicKey, r.cert)
			if err != nil {
				return nil, err
			}
			return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: r.cert}, nil
		},
	}
}

// shapeOf is what the site answers with for name: as last learned, asked
// again in the background once it is old; the first time, asked now, for
// at most shapeWait. Not known where the site could not be asked.
func (r *realityInbound) shapeOf(ctx context.Context, name string) siteShape {
	r.shapesMu.Lock()
	sh, ok := r.shapes[name]
	if !ok {
		sh = &siteShape{}
		r.shapes[name] = sh
	}
	now := r.now()
	fresh := sh.known && now.Sub(sh.at) < shapeFresh
	if !fresh && !sh.asking && (sh.tried.IsZero() || now.Sub(sh.tried) >= shapeRetry) {
		sh.asking, sh.waiters, sh.tried = true, make(chan struct{}), now
		go r.askSite(name, sh)
	}
	known, waiters := sh.known, sh.waiters
	r.shapesMu.Unlock()
	if !known && waiters != nil {
		select {
		case <-waiters:
		case <-time.After(shapeWait):
		case <-ctx.Done():
		}
	}
	r.shapesMu.Lock()
	defer r.shapesMu.Unlock()
	return *sh
}

// askSite connects to the site as a browser does, for name, and keeps the
// key exchange and protocol it answered with.
func (r *realityInbound) askSite(name string, sh *siteShape) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var curve tls.CurveID
	var alpn string
	d := net.Dialer{Timeout: 10 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", r.target)
	if err == nil {
		c := tls.Client(raw, &tls.Config{ServerName: name, NextProtos: []string{"h2", "http/1.1"}, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
		if err = c.HandshakeContext(ctx); err == nil {
			st := c.ConnectionState()
			curve, alpn = st.CurveID, st.NegotiatedProtocol
		}
		c.Close()
	}
	r.shapesMu.Lock()
	defer r.shapesMu.Unlock()
	if err == nil {
		was := *sh
		sh.curve, sh.alpn, sh.known, sh.at = curve, alpn, true, r.now()
		if !was.known || was.curve != curve || was.alpn != alpn {
			r.log.Info("the real site's answer, which the way answers with too", "name", name, "key exchange", curve.String(), "protocol", alpn)
		}
	} else {
		r.log.Warn("the real site could not be asked how it answers; the way answers as it does by default", "name", name, "target", r.target, "err", err)
		if sh.known {
			sh.at = r.now() // what it said last stands a while longer
		}
	}
	sh.asking = false
	close(sh.waiters)
	sh.waiters = nil
}

// toTarget hands a connection, and what was read from it, to the target.
func (r *realityInbound) toTarget(ctx context.Context, conn net.Conn, read []byte) {
	d := net.Dialer{Timeout: 10 * time.Second}
	back, err := d.DialContext(ctx, "tcp", r.target)
	if err != nil {
		r.log.Warn("the target does not answer", "target", r.target, "err", err)
		return
	}
	defer back.Close()
	if _, err := back.Write(read); err != nil {
		return
	}
	transport.Join(ctx, idle{conn, decoyTimeout}, idle{back, decoyTimeout})
}

// replays remembers the notes seen within the window a clock may be off by,
// in two generations.
type replays struct {
	mu       sync.Mutex
	window   time.Duration
	max      int
	now, old map[string]struct{}
	turned   time.Time
}

func newReplays(window time.Duration, max int) *replays {
	return &replays{window: window, max: max, now: map[string]struct{}{}, old: map[string]struct{}{}}
}

// first reports whether id is seen for the first time, and remembers it.
func (r *replays) first(id []byte, at time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at.Sub(r.turned) > 2*r.window || len(r.now) >= r.max {
		r.old, r.now, r.turned = r.now, map[string]struct{}{}, at
	}
	k := string(id)
	if _, ok := r.now[k]; ok {
		return false
	}
	if _, ok := r.old[k]; ok {
		return false
	}
	r.now[k] = struct{}{}
	return true
}
