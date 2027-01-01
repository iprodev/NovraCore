// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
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
// or so that a filter reads another name in it, or none (package decoy). That is
// done where the connection is TCP's own, straight over the network, outside of any
// tunnel of this device's (sockmark); where it cannot be the ClientHello goes as it
// is.
type helloTLS struct {
	way      string // the session's name, for what is said of it
	below    transport.StreamDialer
	host     string // the name asked for
	tls      carrier.Options
	fragment *tlsfrag.Fragment
	hello    string // one that hellos.Hides, or ""
	ways     func() transport.CDNWays
	straight bool // to the server itself, and not to a CDN
	// keeps, if not "", is what the tickets are kept by that connections go on with an
	// earlier one's TLS session with, with the address (resumes).
	keeps  string
	logger *slog.Logger

	told sync.Map // the names of decoys that the log said an answer came behind (says)
}

// says is how loud the log says that a connection made behind a decoy with name was
// answered: once for each name of the way's, and the others for who looks closely. A way
// that goes over short connections makes several a second.
func (s *helloTLS) says(name string) slog.Level {
	if _, told := s.told.LoadOrStore(name, nil); told {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}

// far is what the way makes TLS with, for what is said of it.
func (s *helloTLS) far() string {
	if s.straight {
		return "the server"
	}
	return "the CDN"
}

// cdnWaysOf is env's ways through a CDN; without any, what comes with Novra.
func cdnWaysOf(env transport.Env) func() transport.CDNWays {
	if env.CDN != nil {
		return env.CDN
	}
	first := hellos.Initial()
	return func() transport.CDNWays {
		return transport.CDNWays{Names: first.Names, TTL: first.TTL, Split: first.Split, Record: first.Record}
	}
}

// helloForm reads the "hello" option of a way. own says that the name it asks for is
// its server's own: one that asks for another site's, over REALITY, begins in two
// pieces alone.
func helloForm(o *hellos.Option, fragment *tlsfrag.Fragment, own, ech bool) (string, error) {
	switch {
	case o == nil:
		return "", nil
	case o.Validate() != nil:
		return "", fmt.Errorf("hello: %v", o.Validate())
	case !own && !hellos.InTwo(o.As):
		return "", fmt.Errorf("hello: %s is not for REALITY, whose name is another site's", o.As)
	case fragment != nil || ech:
		return "", errors.New("hello: the ClientHello goes whole, its name as it is (fragment, ech)")
	}
	return o.As, nil
}

// tlsTickets are what the ways of this program go on with earlier TLS sessions by.
var tlsTickets carrier.Tickets

// resumes has the way's connections go on with the TLS session of an earlier one to the same
// address, of this way or of another that goes by the same certificates (o and ca): most of
// the packets that a CDN's answer is are its certificates. Not where the name goes encrypted,
// nor as Go's own TLS, which keep none.
func (s *helloTLS) resumes(o carrier.Options, ca []byte) {
	if len(o.ECH) > 0 || o.Fingerprint == carrier.FingerprintGo {
		return
	}
	h := sha256.New()
	fmt.Fprintf(h, "%q %q %x ", s.host, o.Fingerprint, o.Pins)
	h.Write(ca)
	s.keeps = string(h.Sum(nil))
}

// goesWith is for how long the last message of a TLS handshake waits for the request that
// comes next, to go with it.
const goesWith = 3 * time.Millisecond

// tlsAt is how TLS is made to at, by one connection, the one that is made in ctx.
func (s *helloTLS) tlsAt(ctx context.Context, at transport.Address) carrier.Options {
	o := s.tls
	o.Together = goesWith
	if d := shortOf(ctx); d != nil {
		o.Small = d.small
	}
	if s.keeps != "" {
		o.Tickets = tlsTickets.At(s.keeps + at.String())
	}
	return o
}

// resumed reports whether conn, which handshake made, goes on with an earlier TLS session.
func resumed(conn net.Conn) bool {
	if c, ok := conn.(shownConn); ok {
		conn = c.Conn
	}
	return carrier.Resumed(conn)
}

// dear reports whether conn does not, and the next connection to the same address may.
func (s *helloTLS) dear(conn net.Conn) bool { return s.keeps != "" && !resumed(conn) }

// handshake makes TLS to at for the name, offering protocols, and returns the one
// agreed on.
func (s *helloTLS) handshake(ctx context.Context, at transport.Address, protocols []string) (conn net.Conn, agreed string, err error) {
	if s.hello == hellos.Decoy {
		conn, agreed, err = s.behindDecoy(ctx, at, protocols)
	} else {
		conn, agreed, err = s.tlsAt(ctx, at).DialTLS(ctx, s.host, protocols, func(ctx context.Context) (net.Conn, error) {
			raw, err := s.below.DialStream(ctx, at)
			if err != nil {
				return nil, err
			}
			return begins(raw, s.hello, s.fragment, s.ways), nil
		})
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		return nil, "", fmt.Errorf("session %s: TLS at %s: %w", s.way, at.String(), err)
	}
	return conn, agreed, nil
}

// begins is raw, just made, its first message, a ClientHello, to be sent in form,
// which hellos.Hides but for a decoy, or cut as fragment says; with neither, and
// in a form where raw is not TCP's own, as it is. ways has the numbers of those
// in two pieces.
func begins(raw net.Conn, form string, fragment *tlsfrag.Fragment, ways func() transport.CDNWays) net.Conn {
	tcp, straight := raw.(*net.TCPConn)
	if straight {
		switch form {
		case hellos.Urgent:
			return decoy.Urgent(tcp)
		case hellos.Split:
			return decoy.Split(tcp, ways().Split)
		case hellos.Disorder:
			return decoy.Disorder(tcp)
		case hellos.Records:
			return decoy.Records(tcp, ways().Record)
		}
	}
	if fragment == nil {
		return raw
	}
	if straight {
		tcp.SetNoDelay(true) // each piece its own segment
	}
	return tlsfrag.Client(raw, *fragment)
}

// eachName opens the session's own connection with once, which returns the name a
// decoy showed on it, if one did, whatever became of it. Behind a decoy it may be
// answered, and stopped with the few packets after: another name is shown then,
// while there is one, or the same once more that got through lately (decoy.Known's Stands).
func (s *helloTLS) eachName(ctx context.Context, once func(context.Context) (*leg, string, error)) (*leg, error) {
	for tries := 1; ; tries++ {
		l, shown, err := once(ctx)
		if err == nil || shown == "" || ctx.Err() != nil || !stopped(err) {
			return l, err
		}
		ways := s.ways()
		ways.NameFailed(shown)
		if !ways.Known.Left(ways.Names) || tries > len(ways.Names) {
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

// errNotMeant: the server answered, and not what the decoy stood for. errSentAgain: for the
// system sent the decoy itself again, as one that copies what a socket is given does, and the
// next goes inside the message (decoy.Known's SentAgain).
var (
	errNotMeant  = errors.New("what the server answered is not what was meant: the system may have sent the decoy again")
	errSentAgain = errors.New("the system sent the decoy itself again, and the server answered that")
)

// behindDecoy makes TLS to at behind a decoy, with each name in turn until one gets
// through: what worked last on the network first, by what is known as each has its
// turn, as another address may have found which are stopped meanwhile. One that got
// through lately has a second turn ahead of the others.
func (s *helloTLS) behindDecoy(ctx context.Context, at transport.Address, protocols []string) (net.Conn, string, error) {
	ways := s.ways()
	if len(ways.Names) == 0 {
		return s.tlsAt(ctx, at).DialTLS(ctx, s.host, protocols, func(ctx context.Context) (net.Conn, error) { return s.below.DialStream(ctx, at) })
	}
	var errs []error
	tried := ""
	for left := ways.Names; len(left) > 0; {
		left = ways.Known.Order(left)
		name := left[0]
		var err error
		for range decoysFurther {
			var conn net.Conn
			var agreed string
			if conn, agreed, err = s.behind(ctx, at, protocols, name, ways); err == nil {
				return conn, agreed, nil
			}
			if errors.Is(err, errSentAgain) {
				continue // the next goes another way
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
		if tried == name || !ways.Known.Stands(name) {
			left = slices.DeleteFunc(left, func(n string) bool { return n == name })
		}
		tried = name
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

// cut reports whether err is of a connection that was cut, or on which someone
// else answered, as a filter does that has a page of its own shown for a site it
// stops.
func cut(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || carrier.NotTLS(err)
}

// behind makes TLS to at behind a decoy that shows name, and notes what is learned
// of it: of how far one is to go only where that is measured, and not set. Where the system
// sends a decoy itself again that goes inside the message (decoy.Inside), and nothing is
// measured.
func (s *helloTLS) behind(ctx context.Context, at transport.Address, protocols []string, name string, ways transport.CDNWays) (net.Conn, string, error) {
	var (
		conn *decoy.Conn // that it went on
		to   netip.Addr
		went time.Time
		ttl  int
		why  error // it goes on none
	)
	with := s.tlsAt(ctx, at)
	with.NameWithin = decoy.NameWithin
	if with.Before13 {
		with.Least = insideMost // one is not that long by itself
	}
	inside := ways.Known.Inside()
	if inside {
		if ttl, why = ways.Known.Ahead(); why == nil {
			with.Inside, why = carrier.HelloFor(name, insideMost)
		}
	}
	made, agreed, err := with.DialTLS(ctx, s.host, protocols, func(ctx context.Context) (net.Conn, error) {
		raw, err := s.below.DialStream(ctx, at)
		if err != nil {
			return nil, err
		}
		tcp, ok := raw.(*net.TCPConn)
		if !ok {
			why = errors.New("the way is not straight over the network")
			return raw, nil
		}
		if inside {
			if why == nil {
				conn = decoy.Inside(tcp, with.Inside, ttl)
				return goesAhead(ctx, conn), nil
			}
			return raw, nil
		}
		there, err := netip.ParseAddrPort(tcp.RemoteAddr().String())
		if err != nil {
			why = err
			return raw, nil
		}
		if ttl = ways.TTL; ttl == 0 {
			ttl, err = ways.Known.TTL(ctx, sockmark.Dialer(), there, decoy.Trip(tcp))
			if ctx.Err() != nil || errors.Is(err, decoy.ErrArrives) {
				// It is not wanted any more, or other addresses are to answer: the name
				// is not shown for it.
				raw.Close()
				return nil, cmp.Or(ctx.Err(), err)
			}
			if why = err; why != nil {
				return raw, nil
			}
		}
		to, went = there.Addr(), time.Now()
		conn = decoy.Client(tcp, func(most int) ([]byte, error) { return carrier.HelloFor(name, most) }, ttl)
		return goesAhead(ctx, conn), nil
	})
	if conn != nil && why == nil {
		why = conn.AsItIs()
	}
	switch {
	case why != nil:
		s.logger.Debug("the first message to "+s.far()+" went as it is, without a decoy", "why", why)
		if err != nil {
			return nil, "", fmt.Errorf("%w: %w", errAsItIs, err)
		}
		if conn != nil {
			conn.SetReadDeadline(time.Time{})
		}
		return made, agreed, nil
	case err == nil:
		conn.SetReadDeadline(time.Time{})
		if inside {
			ways.Known.AheadFared(ttl, true)
		} else if ways.TTL == 0 {
			ways.Known.Answered(to, went, true)
		}
		s.logger.Log(ctx, s.says(name), "a decoy went ahead to "+s.far()+", and it answered", "name", redact.Shown(name), "routers", ttl, "inside", inside)
		return shownConn{made, name}, agreed, nil
	case conn == nil || ctx.Err() != nil:
		return nil, "", err // no connection was made, or it is not wanted any more
	case !carrier.NotTLS(err) && arrived(conn, to, ways):
		if ways.TTL == 0 {
			ways.Known.Arrived(to, went)
		}
		return nil, "", errors.Join(errArrived, err)
	case cut(err):
		// A filter's own page acknowledges what was sent as the server would
		// one that arrived.
		ways.NameFailed(name)
		return nil, "", err
	case inside && !stopped(err):
		return nil, "", err // the server's own word, of the message as it was meant
	case inside:
		ways.Known.AheadFared(ttl, false)
	case !stopped(err) && ways.Known.SentAgain():
		return nil, "", errors.Join(errSentAgain, err)
	case ways.TTL == 0:
		ways.Known.Answered(to, went, false)
	}
	if !stopped(err) {
		return nil, "", errors.Join(errNotMeant, err)
	}
	ways.NameSilent(name)
	return nil, "", err
}

// arrived reports whether the decoy on conn, to the server at to, arrived. Where the server was
// answered behind one lately it did not for all that everything was acknowledged and no answer came:
// so it is too where the line stands still a moment later.
func arrived(conn *decoy.Conn, to netip.Addr, ways transport.CDNWays) bool {
	it, surely := conn.Arrived()
	return it && (surely || ways.TTL > 0 || !ways.Known.Did(to))
}

// insideMost is how long a decoy inside the message may be, the browser's it is like being
// shorter; and how long a message is for one to be seen in its place.
const insideMost = 600

// goesAhead is conn, which a decoy is to go ahead on: what is answered is waited for for so long,
// from when it went.
func goesAhead(ctx context.Context, conn *decoy.Conn) net.Conn {
	waits := func() { conn.SetReadDeadline(time.Now().Add(decoy.AnswersWithin)) }
	waits()
	conn.Sent = func() { waits(); phase.Mark(ctx, phase.Decoy) }
	return conn
}
