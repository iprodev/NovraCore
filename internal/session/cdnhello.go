// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/redact"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/transport"
)

// helloTLS is how a way makes TLS over TCP: with its ClientHello whole, in pieces,
// or, through a CDN, so that a filter reads another name in it, or none (package
// decoy). That is done where the connection is TCP's own, straight over the
// network; where it cannot be the ClientHello goes as it is.
type helloTLS struct {
	way      string // the session's name, for what is said of it
	below    transport.StreamDialer
	host     string // the name asked for
	tls      carrier.Options
	fragment *tlsfrag.Fragment
	hello    string // hellos.Decoy, hellos.Urgent, or neither
	ways     func() transport.CDNWays
	logger   *slog.Logger
}

// cdnWaysOf is env's ways through a CDN; without any, what comes with Novra.
func cdnWaysOf(env transport.Env) func() transport.CDNWays {
	if env.CDN != nil {
		return env.CDN
	}
	first := hellos.Initial()
	return func() transport.CDNWays { return transport.CDNWays{Names: first.Names, TTL: first.TTL} }
}

// helloForm reads the "hello" option of a way through a CDN.
func helloForm(o *hellos.Option, fragment *tlsfrag.Fragment, ech bool) (string, error) {
	switch {
	case o == nil:
		return "", nil
	case o.Validate() != nil:
		return "", fmt.Errorf("hello: %v", o.Validate())
	case fragment != nil || ech:
		return "", errors.New("hello: the ClientHello goes whole, its name as it is (fragment, ech)")
	}
	return o.As, nil
}

// handshake makes TLS to at for the name, offering protocols, and returns the one
// agreed on.
func (s *helloTLS) handshake(ctx context.Context, at transport.Address, protocols []string) (conn net.Conn, agreed string, err error) {
	switch s.hello {
	case hellos.Decoy:
		conn, agreed, err = s.behindDecoy(ctx, at, protocols)
	case hellos.Urgent:
		conn, agreed, err = s.tlsOver(ctx, protocols, func(ctx context.Context) (net.Conn, error) { return urgently(ctx, s.below, at) })
	default:
		conn, agreed, err = s.tlsOver(ctx, protocols, func(ctx context.Context) (net.Conn, error) { return inPieces(ctx, s.below, at, s.fragment) })
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		return nil, "", fmt.Errorf("session %s: TLS at %s: %w", s.way, at.String(), err)
	}
	return conn, agreed, nil
}

// tlsOver makes TLS for the name over what dial makes.
func (s *helloTLS) tlsOver(ctx context.Context, protocols []string, dial func(context.Context) (net.Conn, error)) (net.Conn, string, error) {
	return s.tls.DialTLS(ctx, s.host, protocols, dial)
}

// inPieces is a connection to at, whose first message is cut as fragment
// says, if it is given.
func inPieces(ctx context.Context, below transport.StreamDialer, at transport.Address, fragment *tlsfrag.Fragment) (net.Conn, error) {
	raw, err := below.DialStream(ctx, at)
	if err != nil || fragment == nil {
		return raw, err
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
	}
	return tlsfrag.Client(raw, *fragment), nil
}

// eachName opens the session's own connection with once, which returns the name a
// decoy showed on it, if one did, whatever became of it. Behind a decoy it may be
// answered, and stopped with the few packets after: another name is shown then,
// while there is one.
func (s *helloTLS) eachName(ctx context.Context, once func(context.Context) (*leg, string, error)) (*leg, error) {
	for tries := 1; ; tries++ {
		l, shown, err := once(ctx)
		if err == nil || shown == "" || ctx.Err() != nil || !stopped(err) {
			return l, err
		}
		ways := s.ways()
		ways.NameFailed(shown)
		if !ways.Known.Left(ways.Names) || tries >= len(ways.Names) {
			return nil, err
		}
	}
}

// shownOn is the name a decoy showed on conn, if one did, and until when what
// follows is waited for on it then: not for as long as on another, as the network
// may have stopped it with its next packets.
func shownOn(conn net.Conn) (name string, until time.Time) {
	if c, ok := conn.(shownConn); ok {
		return c.name, time.Now().Add(2 * decoy.AnswersWithin)
	}
	return "", time.Time{}
}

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
func (s *helloTLS) behindDecoy(ctx context.Context, at transport.Address, protocols []string) (net.Conn, string, error) {
	ways := s.ways()
	names := ways.Known.Order(ways.Names)
	if len(names) == 0 {
		return s.tlsOver(ctx, protocols, func(ctx context.Context) (net.Conn, error) { return s.below.DialStream(ctx, at) })
	}
	var errs []error
	for _, name := range names {
		var err error
		for range decoysFurther {
			var conn net.Conn
			var agreed string
			if conn, agreed, err = s.behind(ctx, at, protocols, name, ways); err == nil {
				return conn, agreed, nil
			}
			if !errors.Is(err, errArrived) {
				break
			}
			if ways.TTL > 0 {
				// It goes as far as was set, whatever the name.
				return nil, "", fmt.Errorf("behind %s: %w: %d routers are too many", name, err, ways.TTL)
			}
		}
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		errs = append(errs, fmt.Errorf("behind %s: %w", name, err))
		if !anotherName(err) || ways.TTL == 0 && ways.Known.Rests() {
			break
		}
	}
	return nil, "", errors.Join(errs...)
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
func (s *helloTLS) behind(ctx context.Context, at transport.Address, protocols []string, name string, ways transport.CDNWays) (net.Conn, string, error) {
	var (
		conn *decoy.Conn // that it went on
		to   netip.Addr
		ttl  int
		why  error // it goes on none
	)
	made, agreed, err := s.tlsOver(ctx, protocols, func(ctx context.Context) (net.Conn, error) {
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
			return nil, "", fmt.Errorf("%w: %w", errAsItIs, err)
		}
		if conn != nil {
			conn.SetReadDeadline(time.Time{})
		}
		return made, agreed, nil
	case err == nil:
		conn.SetReadDeadline(time.Time{})
		if ways.TTL == 0 {
			ways.Known.Answered(to, true)
		}
		s.logger.Info("a decoy went ahead to the CDN, and it answered", "name", redact.Shown(name), "routers", ttl)
		return shownConn{made, name}, agreed, nil
	case conn == nil || ctx.Err() != nil:
		return nil, "", err // no connection was made, or it is not wanted any more
	case conn.Arrived():
		if ways.TTL == 0 {
			ways.Known.Arrived(to)
		}
		return nil, "", errors.Join(errArrived, err)
	case cut(err):
		ways.NameFailed(name)
		return nil, "", err
	}
	if ways.TTL == 0 {
		ways.Known.Answered(to, false)
	}
	if !stopped(err) {
		return nil, "", errors.Join(errNotMeant, err)
	}
	ways.NameSilent(name)
	return nil, "", err
}
