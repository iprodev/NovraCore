// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/rtc"
	"github.com/iprodev/novracore/internal/session"
)

// WebRTCCertificateFile is the WebRTC ways' DTLS certificate and its key,
// beside the configuration; links name its fingerprint.
const WebRTCCertificateFile = "webrtc.pem"

// webrtcCertificate reads the WebRTC ways' certificate, made the first
// time. It lasts long: browsers do not look at its dates, only at its
// fingerprint, which links carry.
func webrtcCertificate(dir string) (tls.Certificate, error) {
	path := filepath.Join(dir, WebRTCCertificateFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		c, err := rtc.NewCertificate(20 * 365 * 24 * time.Hour)
		if err != nil {
			return tls.Certificate{}, err
		}
		if b, err = rtc.EncodeCertificate(c); err != nil {
			return tls.Certificate{}, err
		}
		if err := writeNew(path, b); err != nil && !errors.Is(err, os.ErrExist) {
			return tls.Certificate{}, err
		} else if err != nil {
			if b, err = os.ReadFile(path); err != nil {
				return tls.Certificate{}, err
			}
		}
	} else if err != nil {
		return tls.Certificate{}, err
	}
	return rtc.DecodeCertificate(b)
}

// webrtcCertificate returns the WebRTC ways' certificate, made or read
// the first time it is asked for.
func (s *Server) webrtcCertificate() (tls.Certificate, error) {
	s.certMu.Lock()
	defer s.certMu.Unlock()
	if s.rtcCert != nil {
		return *s.rtcCert, nil
	}
	c, err := webrtcCertificate(s.dir)
	if err != nil {
		return tls.Certificate{}, err
	}
	s.rtcCert = &c
	return c, nil
}

// webrtcInbound serves sessions in WebRTC data channels, answering on one
// UDP port as a media server does: whoever checks it with the way's ICE
// name and password may set up DTLS and open channels, in each of which
// the session's own handshake checks who the user is.
type webrtcInbound struct {
	server  *rtc.Server
	session session.ServerConfig
	handle  func(context.Context, net.Conn)
	log     *slog.Logger
	// behind returns the client one of this machine's relays relays for.
	behind func(net.Addr) (netip.AddrPort, bool)
}

func newWebRTCInbound(in Inbound, cert tls.Certificate, cfg session.ServerConfig, handle func(context.Context, net.Conn), behind func(net.Addr) (netip.AddrPort, bool), log *slog.Logger) *webrtcInbound {
	w := &webrtcInbound{session: cfg, handle: handle, behind: behind, log: log}
	w.server = &rtc.Server{
		Credentials: rtc.Credentials{Ufrag: in.User, Pwd: in.Secret},
		Certificate: cert, Handle: w.channel, Logger: log,
	}
	return w
}

func (w *webrtcInbound) serve(ctx context.Context, pc net.PacketConn) error {
	return w.server.Serve(ctx, pc)
}

func (w *webrtcInbound) channel(ctx context.Context, c net.Conn) {
	defer c.Close()
	if w.behind != nil {
		if client, ok := w.behind(c.RemoteAddr()); ok {
			w.log.Debug("a channel through this server's relay", "client", client.String())
			c = behindConn{Conn: c, client: net.UDPAddrFromAddrPort(client)}
		}
	}
	c.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	secured, err := session.Handshake(c, w.session)
	if err != nil {
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			w.log.Debug("refused", "reason", refused.Reason)
		}
		return
	}
	c.SetDeadline(time.Time{})
	session.Run(ctx, secured, w.session, w.handle)
}

// NewWebRTCCredentials makes a WebRTC way's ICE name and password (its
// user and secret), as a browser makes its own.
func NewWebRTCCredentials() (user, secret string) {
	c := rtc.NewCredentials()
	return c.Ufrag, c.Pwd
}
