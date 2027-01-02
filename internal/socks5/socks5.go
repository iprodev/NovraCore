// SPDX-License-Identifier: AGPL-3.0-or-later

// Package socks5 implements the parts of SOCKS5 (RFC 1928) Novra needs: a
// server that accepts CONNECT requests from local applications and hands
// them to a transport.StreamDialer, and a client handshake for talking to a
// SOCKS5 proxy at the far end of a tunnel.
package socks5

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/transport"
)

const (
	version5       = 5
	methodNoAuth   = 0x00
	methodUserPass = 0x02 // RFC 1929
	methodNone     = 0xff
	cmdConnect     = 1
	cmdAssociate   = 3 // UDP ASSOCIATE
	// userPassVersion is the version of the username/password exchange.
	userPassVersion = 1

	defaultHandshakeTimeout = 30 * time.Second
	// defaultDialTimeout is generous: connections may cross a DNS tunnel.
	defaultDialTimeout = 60 * time.Second
)

// ErrProtocol is returned for malformed SOCKS5 messages.
var ErrProtocol = errors.New("socks5: protocol error")

// ErrAuth is returned for a wrong username or password.
var ErrAuth = errors.New("socks5: authentication failed")

// Server serves SOCKS5 clients. Without a username it asks for no
// authentication and is meant for loopback listeners; with one, clients
// must give the username and password (RFC 1929), which is what makes it
// fit to listen on a network.
type Server struct {
	Dialer transport.StreamDialer
	// PacketDialer, if set, lets clients send UDP as well (UDP
	// ASSOCIATE). Datagrams, if set too, is asked with every such
	// request whether the dialer carries datagrams at the moment: a
	// client that is told no can fall back on TCP, one whose datagrams
	// go nowhere cannot.
	PacketDialer transport.PacketDialer
	Datagrams    func() bool
	// Username and Password, if Username is set, are required of every
	// client.
	Username, Password string

	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
	// ConnContext, if set, gives the context that is dialled with for what comes over conn,
	// out of Serve's.
	ConnContext func(ctx context.Context, conn net.Conn) context.Context
	// Logger gets a line for each destination that was not reached, but for those that Unmet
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
		conn, err := ln.Accept()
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
			s.handle(ctx, conn)
		}()
	}
}

func (s *Server) handle(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	timeout := s.HandshakeTimeout
	if timeout <= 0 {
		timeout = defaultHandshakeTimeout
	}
	conn.SetDeadline(time.Now().Add(timeout))
	if s.ConnContext != nil {
		ctx = s.ConnContext(ctx, conn)
	}

	command, dst, err := s.readRequest(conn)
	if err != nil {
		var de *transport.DialError
		if errors.As(err, &de) {
			writeReply(conn, de.Code)
		}
		s.Logger.Debug("socks5 request rejected", "err", err)
		return
	}
	if command == cmdAssociate {
		s.associate(ctx, conn)
		return
	}

	dialTimeout := s.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	upstream, err := s.Dialer.DialStream(dctx, dst)
	cancel()
	if replyErr := writeReply(conn, transport.CodeOf(err)); replyErr != nil || upstream == nil {
		if upstream != nil {
			upstream.Close()
			err = replyErr // the client went away before it was told
		}
		if !s.Unmet.Destination(dst.String(), strconv.Itoa(int(dst.Port()))) {
			s.Logger.Debug("socks5 connect failed", "dst", dst, "err", err)
		}
		return
	}
	conn.SetDeadline(time.Time{})
	transport.JoinApp(ctx, conn, upstream, dst.Port())
}

// readRequest runs the greeting and reads the request: its command and
// address.
func (s *Server) readRequest(conn net.Conn) (byte, transport.Address, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, transport.Address{}, err
	}
	if hdr[0] != version5 {
		return 0, transport.Address{}, fmt.Errorf("%w: version %d", ErrProtocol, hdr[0])
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return 0, transport.Address{}, err
	}
	want := byte(methodNoAuth)
	if s.Username != "" {
		want = methodUserPass
	}
	chosen := byte(methodNone)
	if bytes.IndexByte(methods, want) >= 0 {
		chosen = want
	}
	if _, err := conn.Write([]byte{version5, chosen}); err != nil || chosen == methodNone {
		return 0, transport.Address{}, fmt.Errorf("%w: no acceptable method", ErrProtocol)
	}
	if chosen == methodUserPass {
		if err := s.authenticate(conn); err != nil {
			return 0, transport.Address{}, err
		}
	}

	var req [3]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return 0, transport.Address{}, err
	}
	if req[0] != version5 {
		return 0, transport.Address{}, fmt.Errorf("%w: version %d", ErrProtocol, req[0])
	}
	if req[1] != cmdConnect && !(req[1] == cmdAssociate && s.PacketDialer != nil && (s.Datagrams == nil || s.Datagrams())) {
		return 0, transport.Address{}, &transport.DialError{Code: transport.DialCommandNotSupported}
	}
	if req[1] == cmdAssociate {
		// The address says where the client will send from; clients
		// that do not know yet leave it all zeros. It is not needed.
		if err := skipAddress(conn); err != nil {
			return 0, transport.Address{}, &transport.DialError{Code: transport.DialGeneralFailure, Err: err}
		}
		return cmdAssociate, transport.Address{}, nil
	}
	dst, err := transport.ReadAddress(conn)
	if errors.Is(err, transport.ErrAddrType) {
		return 0, dst, &transport.DialError{Code: transport.DialAddrTypeUnsupported, Err: err}
	}
	if err != nil {
		return 0, dst, &transport.DialError{Code: transport.DialGeneralFailure, Err: err}
	}
	return req[1], dst, nil
}

// authenticate runs the username/password exchange of RFC 1929.
func (s *Server) authenticate(conn net.Conn) error {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != userPassVersion {
		return fmt.Errorf("%w: authentication version %d", ErrProtocol, hdr[0])
	}
	user := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, user); err != nil {
		return err
	}
	var n [1]byte
	if _, err := io.ReadFull(conn, n[:]); err != nil {
		return err
	}
	pass := make([]byte, n[0])
	if _, err := io.ReadFull(conn, pass); err != nil {
		return err
	}
	// Compare both, in constant time, whatever the first comparison says.
	ok := subtle.ConstantTimeCompare(user, []byte(s.Username)) & subtle.ConstantTimeCompare(pass, []byte(s.Password))
	status := byte(1)
	if ok == 1 {
		status = 0
	}
	if _, err := conn.Write([]byte{userPassVersion, status}); err != nil {
		return err
	}
	if ok != 1 {
		return ErrAuth
	}
	return nil
}

// writeReply sends a reply with an all-zero bound address.
func writeReply(w io.Writer, code transport.DialCode) error {
	_, err := w.Write([]byte{version5, byte(code), 0, transport.AddrTypeIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// Connect runs a client handshake on rw, asking the SOCKS5 server at the
// other end to connect to dst. A refusal is a *transport.DialError.
func Connect(rw io.ReadWriter, dst transport.Address) error {
	if _, err := rw.Write([]byte{version5, 1, methodNoAuth}); err != nil {
		return err
	}
	var choice [2]byte
	if _, err := io.ReadFull(rw, choice[:]); err != nil {
		return err
	}
	if choice[0] != version5 || choice[1] != methodNoAuth {
		return fmt.Errorf("%w: server wants authentication method %d", ErrProtocol, choice[1])
	}

	req := transport.AppendAddress([]byte{version5, cmdConnect, 0}, dst)
	if _, err := rw.Write(req); err != nil {
		return err
	}
	var rep [3]byte
	if _, err := io.ReadFull(rw, rep[:]); err != nil {
		return err
	}
	if rep[0] != version5 {
		return fmt.Errorf("%w: version %d", ErrProtocol, rep[0])
	}
	if err := skipAddress(rw); err != nil {
		return err
	}
	if code := transport.DialCode(rep[1]); code != transport.DialOK {
		return &transport.DialError{Code: code}
	}
	return nil
}

// skipAddress reads and discards a bound address, which may legitimately
// be all zeros.
func skipAddress(r io.Reader) error {
	var typ [1]byte
	if _, err := io.ReadFull(r, typ[:]); err != nil {
		return err
	}
	var n int
	switch typ[0] {
	case transport.AddrTypeIPv4:
		n = 4
	case transport.AddrTypeIPv6:
		n = 16
	case transport.AddrTypeDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return err
		}
		n = int(l[0])
	default:
		return fmt.Errorf("%w: address type %d", ErrProtocol, typ[0])
	}
	_, err := io.CopyN(io.Discard, r, int64(n+binary.Size(uint16(0))))
	return err
}
