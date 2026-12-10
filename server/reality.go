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
}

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
		seen: newReplays(realityKept), log: log, now: time.Now,
	}, nil
}

func (r *realityInbound) serve(ctx context.Context, ln net.Listener) error {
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
	conn := tls.Server(front, r.tlsConfig(authKey, hello.ServerName))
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
// the name it asked, whose serial only the server could make.
func (r *realityInbound) tlsConfig(authKey []byte, name string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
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

// replays remembers the notes seen within the window, in two generations.
type replays struct {
	mu       sync.Mutex
	max      int
	now, old map[string]struct{}
	turned   time.Time
}

func newReplays(max int) *replays {
	return &replays{max: max, now: map[string]struct{}{}, old: map[string]struct{}{}}
}

// first reports whether id is seen for the first time, and remembers it.
func (r *replays) first(id []byte, at time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at.Sub(r.turned) > 2*realityWindow || len(r.now) >= r.max {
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
