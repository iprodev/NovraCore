// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/websocket"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/session"
)

// cdnInbound serves sessions inside WebSockets, which a CDN opens on the
// server's path for its clients; every other request gets the decoy, or a
// page of the server's own.
type cdnInbound struct {
	path    string
	tls     *tls.Config // nil: plain HTTP to the CDN
	decoy   string
	acme    string // Let's Encrypt's challenges, answered (AcmeWebroot)
	session session.ServerConfig
	handle  func(context.Context, net.Conn)
	log     *slog.Logger
}

func (c *cdnInbound) serve(ctx context.Context, ln net.Listener) error {
	if c.tls != nil {
		ln = tls.NewListener(ln, c.tls)
	}
	ws := websocket.Server{
		// A CDN's request is not a browser's: what it says of its origin
		// does not matter.
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler: func(conn *websocket.Conn) {
			conn.PayloadType = websocket.BinaryFrame
			c.conn(ctx, conn)
		},
	}
	mux := http.NewServeMux()
	mux.Handle(c.path, ws)
	mux.Handle("/", c.other())
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
		ErrorLog:          nil,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() {
		shut, done := context.WithTimeout(context.Background(), 2*time.Second)
		defer done()
		srv.Shutdown(shut)
		srv.Close()
	})
	defer stop()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// other answers what is not the WebSocket: the decoy, or the page.
func (c *cdnInbound) other() http.Handler { return withACME(c.acme, otherHandler(c.decoy, c.log)) }

// otherHandler answers requests that are not a client's: the decoy, or a
// page of the server's own.
func otherHandler(decoy string, log *slog.Logger) http.Handler {
	if decoy == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" && r.URL.Path != "/index.html" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if r.Method != http.MethodHead {
				io.WriteString(w, page)
			}
		})
	}
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: decoy})
			r.Out.Host = r.In.Host
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			log.Warn("the decoy does not answer", "decoy", decoy, "err", err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}
}

// conn serves one session inside a WebSocket.
func (c *cdnInbound) conn(ctx context.Context, conn *websocket.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	secured, err := session.HandshakeFrom(conn, c.session, clientAddr(conn.Request()))
	if err != nil {
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			c.log.Debug("refused", "reason", refused.Reason)
		}
		return
	}
	conn.SetDeadline(time.Time{})
	session.Run(ctx, secured, c.session, c.handle)
}

// clientAddr is where the client of a request is: as a CDN in front says
// (Cloudflare's CF-Connecting-IP, or the first of X-Forwarded-For), else
// the address the request came from. What a request says of itself is not
// proof: it names devices and shows who is online, nothing more.
func clientAddr(r *http.Request) string {
	if r == nil {
		return ""
	}
	for _, h := range []string{r.Header.Get("CF-Connecting-IP"), strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0])} {
		if ip := net.ParseIP(strings.TrimSpace(h)); ip != nil {
			return net.JoinHostPort(ip.String(), "0")
		}
	}
	return r.RemoteAddr
}
