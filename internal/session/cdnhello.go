// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/redact"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
)

// A way through a CDN whose ClientHello a filter reads another name in, or none
// (package decoy). It is done where the connection is TCP's own, straight over
// the network; where it cannot be the ClientHello goes as it is.

// urgently is a connection to at whose ClientHello has an urgent byte in the
// server's name.
func urgently(ctx context.Context, below transport.StreamDialer, at transport.Address) (net.Conn, error) {
	raw, err := below.DialStream(ctx, at)
	if tcp, ok := raw.(*net.TCPConn); ok && err == nil {
		return decoy.Urgent(tcp), nil
	}
	return raw, err
}

// shownConn is a connection on which a decoy showed name.
type shownConn struct {
	net.Conn
	name string
}

// decoysFurther is how often, in one try of a name, one is sent again that goes
// less far, the one before having arrived.
const decoysFurther = 3

// errArrived: the decoy arrived at the server, which took it for the
// ClientHello.
var errArrived = errors.New("the decoy arrived at the server")

// errNotMeant: the server answered, and not what the decoy stood for. A system
// that copies what a socket is given sends the decoy itself again, as Linux does
// before 4.17 over a device that takes a packet from one place in memory alone.
var errNotMeant = errors.New("what the server answered is not what was meant: the system may have sent the decoy again")

// behindDecoy makes TLS to the CDN at at behind a decoy, with each name in turn
// until one gets through: what worked last on the network first.
func (s *CDN) behindDecoy(ctx context.Context, at transport.Address) (net.Conn, error) {
	ways := s.ways()
	names := ways.Known.Order(ways.Names)
	if len(names) == 0 {
		return s.tlsOver(ctx, func(ctx context.Context) (net.Conn, error) { return s.below.DialStream(ctx, at) })
	}
	var errs []error
	for _, name := range names {
		var err error
		for range decoysFurther {
			var conn net.Conn
			if conn, err = s.behind(ctx, at, name, ways); err == nil {
				return conn, nil
			}
			if !errors.Is(err, errArrived) {
				break
			}
			if ways.TTL > 0 {
				// It goes as far as was set, whatever the name.
				return nil, fmt.Errorf("behind %s: %w: %d routers are too many", name, err, ways.TTL)
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errs = append(errs, fmt.Errorf("behind %s: %w", name, err))
		if !anotherName(err) || ways.TTL == 0 && ways.Known.Rests() {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// errAsItIs marks an error of a connection whose ClientHello went as it is.
var errAsItIs = errors.New("without a decoy")

// anotherName reports whether another name may get through where one failed
// with err: it was cut, or nothing came.
func anotherName(err error) bool {
	return !errors.Is(err, errAsItIs) && (stopped(err) || errors.Is(err, errArrived))
}

// stopped reports whether err is of a connection that was cut, or on which
// nothing came in time.
func stopped(err error) bool { return cut(err) || errors.Is(err, os.ErrDeadlineExceeded) }

// cut reports whether err is of a connection that was cut.
func cut(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// behind makes TLS to the CDN at at behind a decoy that shows name, and notes
// what is learned of it: of how far one is to go only where that is measured,
// and not set.
func (s *CDN) behind(ctx context.Context, at transport.Address, name string, ways transport.CDNWays) (net.Conn, error) {
	var (
		conn *decoy.Conn // that it went on
		to   netip.Addr
		ttl  int
		why  error // it goes on none
	)
	made, err := s.tlsOver(ctx, func(ctx context.Context) (net.Conn, error) {
		raw, err := s.below.DialStream(ctx, at)
		if err != nil {
			return nil, err
		}
		tcp, ok := raw.(*net.TCPConn)
		if !ok {
			why = errors.New("the way is not straight over the network")
			return raw, nil
		}
		there, err := netip.ParseAddrPort(tcp.RemoteAddr().String())
		if err != nil {
			why = err
			return raw, nil
		}
		if ttl = ways.TTL; ttl == 0 {
			if ttl, why = ways.Known.TTL(ctx, sockmark.Dialer(), there); why != nil {
				return raw, nil
			}
		}
		to = there.Addr()
		conn = decoy.Client(tcp, func(most int) ([]byte, error) { return carrier.HelloFor(name, most) }, ttl)
		conn.Sent = func() { phase.Mark(ctx, phase.Decoy) }
		conn.SetReadDeadline(time.Now().Add(decoy.AnswersWithin))
		return conn, nil
	})
	if conn != nil && why == nil {
		why = conn.AsItIs()
	}
	switch {
	case why != nil:
		s.logger.Debug("the first message to the CDN went as it is, without a decoy", "why", why)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errAsItIs, err)
		}
		if conn != nil {
			conn.SetReadDeadline(time.Time{})
		}
		return made, nil
	case err == nil:
		conn.SetReadDeadline(time.Time{})
		if ways.TTL == 0 {
			ways.Known.Answered(to, true)
		}
		s.logger.Info("a decoy went ahead to the CDN, and it answered", "name", redact.Shown(name), "routers", ttl)
		return shownConn{made, name}, nil
	case conn == nil || ctx.Err() != nil:
		return nil, err // no connection was made, or it is not wanted any more
	case conn.Arrived():
		if ways.TTL == 0 {
			ways.Known.Arrived(to)
		}
		return nil, errors.Join(errArrived, err)
	case cut(err):
		ways.NameFailed(name)
		return nil, err
	}
	if ways.TTL == 0 {
		ways.Known.Answered(to, false)
	}
	if !stopped(err) {
		return nil, errors.Join(errNotMeant, err)
	}
	ways.NameSilent(name)
	return nil, err
}
