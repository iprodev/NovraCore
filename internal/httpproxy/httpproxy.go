// SPDX-License-Identifier: AGPL-3.0-or-later

// Package httpproxy is an HTTP proxy for the tunnel, beside the SOCKS5
// one, for devices and programs that know only HTTP proxies (a phone's
// Wi-Fi settings, a browser's): CONNECT opens a stream to a host and port,
// through which TLS goes as it is; a request for an http:// address is
// sent on and its answer brought back.
package httpproxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/transport"
)

// Server is an HTTP proxy whose connections Dialer makes.
type Server struct {
	Dialer transport.StreamDialer
	// Username and Password, if Username is set, are required of every
	// client (Proxy-Authorization: Basic).
	Username, Password string
	// HeaderTimeout bounds the reading of a request's head (10 s if 0).
	HeaderTimeout time.Duration
	// DialTimeout bounds a dial (30 s if 0).
	DialTimeout time.Duration
	// ConnContext, if set, gives the context that is dialled with for what comes over conn,
	// out of Serve's.
	ConnContext func(ctx context.Context, conn net.Conn) context.Context
	// Logger gets a line for each connection that could not be made, but for those that Unmet
	// takes.
	Logger *slog.Logger
	Unmet  *logsum.Unmet
}

// Serve accepts connections until ctx is cancelled or the listener fails,
// then closes the listener and waits for open connections to finish.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.Logger == nil {
		s.Logger = slog.New(slog.DiscardHandler)
	}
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
				continue
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serve(ctx, c)
		}()
	}
}

func (s *Server) headerTimeout() time.Duration {
	if s.HeaderTimeout > 0 {
		return s.HeaderTimeout
	}
	return 10 * time.Second
}

func (s *Server) dialTimeout() time.Duration {
	if s.DialTimeout > 0 {
		return s.DialTimeout
	}
	return 30 * time.Second
}

// serve serves one client connection: requests one after another, until
// a CONNECT takes it over or either end closes it.
func (s *Server) serve(ctx context.Context, c net.Conn) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if s.ConnContext != nil {
		ctx = s.ConnContext(ctx, c)
	}
	br := bufio.NewReader(c)
	for {
		c.SetReadDeadline(time.Now().Add(s.headerTimeout()))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		c.SetReadDeadline(time.Time{})
		if !s.allowed(req) {
			io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Novra\"\r\nContent-Length: 0\r\n\r\n")
			if req.Body != nil {
				req.Body.Close()
			}
			continue
		}
		if req.Method == http.MethodConnect {
			s.connect(ctx, c, br, req)
			return
		}
		if !s.forward(ctx, c, req) {
			return
		}
	}
}

// allowed reports whether the request carries the credentials asked for.
func (s *Server) allowed(req *http.Request) bool {
	if s.Username == "" {
		return true
	}
	kind, value, _ := strings.Cut(req.Header.Get("Proxy-Authorization"), " ")
	if !strings.EqualFold(kind, "Basic") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	user, pass, _ := strings.Cut(string(raw), ":")
	return subtle.ConstantTimeCompare([]byte(user), []byte(s.Username)) == 1 &&
		subtle.ConstantTimeCompare([]byte(pass), []byte(s.Password)) == 1
}

func (s *Server) dial(ctx context.Context, hostport string) (net.Conn, error) {
	dst, err := transport.ParseAddress(hostport)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.dialTimeout())
	defer cancel()
	return s.Dialer.DialStream(ctx, dst)
}

// notMade has the log say that there was no connection to hostport.
func (s *Server) notMade(hostport string, err error) {
	if _, port, perr := net.SplitHostPort(hostport); perr == nil && s.Unmet.Destination(hostport, port) {
		return
	}
	s.Logger.Debug("a connection could not be made", "err", err)
}

// connect opens a stream to the host and port asked for, says so, and
// carries bytes both ways until one end is done.
func (s *Server) connect(ctx context.Context, c net.Conn, br *bufio.Reader, req *http.Request) {
	target := req.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	up, err := s.dial(ctx, target)
	if err != nil {
		s.notMade(target, err)
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer up.Close()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	// What the client sent after its request, before the answer.
	if n := br.Buffered(); n > 0 {
		b, _ := br.Peek(n)
		if _, err := up.Write(b); err != nil {
			return
		}
		br.Discard(n)
	}
	transport.Join(ctx, c, up)
}

// forward sends a request for an http:// address on and brings its answer
// back; false when the client's connection is done.
func (s *Server) forward(ctx context.Context, c net.Conn, req *http.Request) bool {
	if req.URL.Scheme != "http" || req.URL.Host == "" {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}
	host := req.URL.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(strings.Trim(host, "[]"), "80")
	}
	up, err := s.dial(ctx, host)
	if err != nil {
		s.notMade(host, err)
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}
	defer up.Close()
	keep := !req.Close && req.ProtoAtLeast(1, 1) && !strings.EqualFold(req.Header.Get("Proxy-Connection"), "close")
	for _, h := range []string{"Proxy-Authorization", "Proxy-Connection", "Proxy-Authenticate"} {
		req.Header.Del(h)
	}
	req.RequestURI = ""
	req.Close = true // one request on each connection out
	if err := req.Write(up); err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}
	resp, err := http.ReadResponse(bufio.NewReader(up), req)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}
	defer resp.Body.Close()
	resp.Close = !keep
	if !keep {
		resp.Header.Set("Connection", "close")
	} else {
		resp.Header.Del("Connection")
	}
	if err := resp.Write(c); err != nil {
		return false
	}
	return keep
}
