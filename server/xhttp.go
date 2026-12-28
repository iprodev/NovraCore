// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"
	"github.com/iprodev/novracore/internal/quicgo/http3"
	"golang.org/x/net/http2"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/session"
)

const (
	// xhttpMaxPost is the most one POST of packet-up may carry.
	xhttpMaxPost = 256<<10 + 1024
	// xhttpEarly bounds the POSTs kept until those before them come.
	xhttpEarly = 64
	// xhttpSessions bounds the sessions an inbound keeps at once.
	xhttpSessions = 4096
	// xhttpWaitForGET is how long a session waits for its long GET.
	xhttpWaitForGET = 30 * time.Second
)

// xhttpInbound serves sessions over HTTP requests: a long GET carries what
// goes down, POSTs what comes up (see session.XHTTPSpec). Every other
// request gets the decoy, or the cover.
type xhttpInbound struct {
	path    string      // without a trailing slash
	tls     *tls.Config // nil: plain HTTP, from a CDN
	decoy   string
	cover   http.Handler // shown when there is no decoy
	acme    string       // Let's Encrypt's challenges, answered (AcmeWebroot)
	session session.ServerConfig
	handle  func(context.Context, net.Conn)
	log     *slog.Logger
	// h3 is the UDP socket HTTP/3 is served on, if the way offers it;
	// altPort, the port its TCP answers tell browsers to find it on.
	h3      net.PacketConn
	altPort int

	mu       sync.Mutex
	sessions map[string]*xhttpSession
	ctx      context.Context
}

type xhttpSession struct {
	conn *session.XHTTPConn
	mu   sync.Mutex
	next uint64
	// early are POSTs that came before those before them.
	early     map[uint64][]byte
	down, up  bool // a GET, or a stream-up POST, is attached
	closeOnce sync.Once
}

func (x *xhttpInbound) serve(ctx context.Context, ln net.Listener) error {
	x.ctx, x.sessions = ctx, map[string]*xhttpSession{}
	mux := http.NewServeMux()
	mux.HandleFunc(x.path+"/", x.request)
	mux.Handle("/", withACME(x.acme, otherHandler(x.decoy, x.cover, x.log)))
	var handler http.Handler = mux
	var h3 *http3.Server
	if x.h3 != nil && x.tls != nil {
		// As a site that offers HTTP/3 does: said in every answer over
		// TCP, and served on the same port over UDP.
		alt := fmt.Sprintf(`h3=":%d"; ma=86400`, x.altPort)
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Alt-Svc", alt)
			mux.ServeHTTP(w, r)
		})
		h3 = &http3.Server{
			Handler:     mux,
			TLSConfig:   http3.ConfigureTLSConfig(x.tls.Clone()),
			QUICConfig:  session.QUICConfig(false),
			IdleTimeout: 2 * time.Minute,
			Logger:      x.log,
		}
		go func() {
			if err := h3.Serve(x.h3); err != nil && ctx.Err() == nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, quic.ErrServerClosed) {
				x.log.Warn("HTTP/3 stopped", "err", err)
			}
		}()
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          slog.NewLogLogger(x.log.Handler(), slog.LevelDebug),
	}
	if x.tls != nil {
		conf := x.tls.Clone()
		conf.NextProtos = append([]string{"h2", "http/1.1"}, without(conf.NextProtos, "h2", "http/1.1")...)
		if err := http2.ConfigureServer(srv, &http2.Server{IdleTimeout: 2 * time.Minute}); err != nil {
			return err
		}
		ln = tls.NewListener(ln, conf)
	}
	stop := context.AfterFunc(ctx, func() {
		shut, done := context.WithTimeout(context.Background(), 2*time.Second)
		defer done()
		srv.Shutdown(shut)
		srv.Close()
		if h3 != nil {
			h3.Close()
			x.h3.Close()
		}
		x.mu.Lock()
		all := make([]*xhttpSession, 0, len(x.sessions))
		for _, s := range x.sessions {
			all = append(all, s)
		}
		x.mu.Unlock()
		for _, s := range all {
			s.conn.Close()
		}
	})
	defer stop()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// without is list less the given names.
func without(list []string, names ...string) []string {
	var out []string
	for _, p := range list {
		keep := true
		for _, n := range names {
			if p == n {
				keep = false
			}
		}
		if keep {
			out = append(out, p)
		}
	}
	return out
}

// request is a request on the secret path: GET path/ID, POST path/ID/SEQ
// (packet-up) or POST path/ID (stream-up).
func (x *xhttpInbound) request(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, x.path+"/"), "/")
	id := parts[0]
	if len(id) != 32 || !isHex(id) || len(parts) > 2 {
		http.NotFound(w, r)
		return
	}
	switch {
	case r.Method == http.MethodGet && len(parts) == 1:
		x.download(w, r, id)
	case r.Method == http.MethodPost && len(parts) == 2:
		seq, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		x.packet(w, r, id, seq)
	case r.Method == http.MethodPost && len(parts) == 1:
		x.streamUp(w, r, id)
	default:
		http.NotFound(w, r)
	}
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// get returns the session id, made and begun if it is new.
func (x *xhttpInbound) get(id string, r *http.Request) (*xhttpSession, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if s := x.sessions[id]; s != nil {
		return s, nil
	}
	if len(x.sessions) >= xhttpSessions {
		return nil, errors.New("too many sessions")
	}
	remote, _ := net.ResolveTCPAddr("tcp", clientAddr(r))
	if remote == nil {
		remote = &net.TCPAddr{}
	}
	s := &xhttpSession{early: map[uint64][]byte{}}
	s.conn = session.NewXHTTPConn(&net.TCPAddr{}, remote, func() error {
		s.closeOnce.Do(func() {
			x.mu.Lock()
			if x.sessions[id] == s {
				delete(x.sessions, id)
			}
			x.mu.Unlock()
		})
		return nil
	})
	x.sessions[id] = s
	// Without its GET in time, it was no client's.
	time.AfterFunc(xhttpWaitForGET, func() {
		s.mu.Lock()
		down := s.down
		s.mu.Unlock()
		if !down {
			s.conn.Close()
		}
	})
	go x.run(s)
	return s, nil
}

// run serves the session's handshake and then the session.
func (x *xhttpInbound) run(s *xhttpSession) {
	defer s.conn.Close()
	s.conn.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	secured, err := session.Handshake(s.conn, x.session)
	if err != nil {
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			x.log.Debug("refused", "reason", refused.Reason)
		}
		return
	}
	s.conn.SetDeadline(time.Time{})
	session.Run(x.ctx, secured, x.session, x.handle)
}

// download sends the session's bytes down for as long as the GET lasts.
func (x *xhttpInbound) download(w http.ResponseWriter, r *http.Request, id string) {
	s, err := x.get(id, r)
	if err != nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	taken := s.down
	s.down = true
	s.mu.Unlock()
	if taken {
		http.Error(w, "conflict", http.StatusConflict)
		return
	}
	flusher, _ := w.(http.Flusher)
	h := w.Header()
	h.Set("Content-Type", session.XHTTPContentType)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}
	// The session ends with its GET.
	stop := context.AfterFunc(r.Context(), func() { s.conn.Close() })
	defer stop()
	defer s.conn.Close()
	for {
		chunk, err := s.conn.Take(64 << 10)
		if err != nil {
			return
		}
		if _, err := w.Write(chunk); err != nil {
			return
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
}

// packet takes one POST of packet-up, in its place.
func (x *xhttpInbound) packet(w http.ResponseWriter, r *http.Request, id string, seq uint64) {
	body, err := io.ReadAll(io.LimitReader(r.Body, xhttpMaxPost+1))
	if err != nil {
		return
	}
	if len(body) > xhttpMaxPost {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	s, err := x.get(id, r)
	if err != nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case seq < s.next:
		// Had already.
	case seq == s.next:
		if err := s.conn.Deliver(body); err != nil {
			http.NotFound(w, r)
			return
		}
		s.next++
		for {
			b, ok := s.early[s.next]
			if !ok {
				break
			}
			delete(s.early, s.next)
			if err := s.conn.Deliver(b); err != nil {
				http.NotFound(w, r)
				return
			}
			s.next++
		}
	default:
		if len(s.early) >= xhttpEarly || seq-s.next > xhttpEarly*4 {
			s.conn.Close()
			http.Error(w, "out of order", http.StatusBadRequest)
			return
		}
		s.early[seq] = body
	}
	w.WriteHeader(http.StatusOK)
}

// streamUp takes the body of a POST that stays open as what comes up.
func (x *xhttpInbound) streamUp(w http.ResponseWriter, r *http.Request, id string) {
	s, err := x.get(id, r)
	if err != nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	taken := s.up
	s.up = true
	s.mu.Unlock()
	if taken {
		http.Error(w, "conflict", http.StatusConflict)
		return
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Body.Read(buf)
		if n > 0 {
			if derr := s.conn.Deliver(buf[:n]); derr != nil {
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				s.conn.EndUp(io.EOF)
				w.WriteHeader(http.StatusOK)
			} else {
				s.conn.Close()
			}
			return
		}
	}
}
