// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xtaci/smux"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/short"
)

// maxSessionsPerUser is how many sessions that can move a user may have at
// once; past it, the one used least lately is ended.
const maxSessionsPerUser = 16

// Sessions keeps a server's sessions that can move, by user and name, so
// that a client takes its session up again over whichever way it comes
// back by. A session waits for its client for a while after its way is
// lost, then ends.
type Sessions struct {
	mu     sync.Mutex
	byName map[sessionName]*serverSession
	byUser map[[noise.KeySize]byte][]*serverSession
	// shorts are the ways that are made of short connections, by user and name.
	shorts map[sessionName]*short.Stream
	// seats are the places of each device's connections, where a way has only so many.
	seats seats
}

type sessionName struct {
	user [noise.KeySize]byte
	id   [idSize]byte
}

// serverSession is a session that can move, on the server.
type serverSession struct {
	name sessionName
	d    *durable
	pass *Pass
	used time.Time // under Sessions.mu
}

// NewSessions returns an empty keeper of sessions.
func NewSessions() *Sessions {
	return &Sessions{byName: map[sessionName]*serverSession{}, byUser: map[[noise.KeySize]byte][]*serverSession{}, shorts: map[sessionName]*short.Stream{}}
}

// Len is how many sessions there are.
func (ss *Sessions) Len() int {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return len(ss.byName)
}

func (ss *Sessions) find(name sessionName) *serverSession {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s := ss.byName[name]
	if s != nil {
		s.used = time.Now()
	}
	return s
}

// add keeps s, ending the oldest of its user's if there are too many.
func (ss *Sessions) add(s *serverSession) {
	ss.mu.Lock()
	var ended []*serverSession
	if old := ss.byName[s.name]; old != nil {
		ended = append(ended, old)
		ss.dropLocked(old)
	}
	list := ss.byUser[s.name.user]
	for len(list) >= maxSessionsPerUser {
		oldest := 0
		for i := range list {
			if list[i].used.Before(list[oldest].used) {
				oldest = i
			}
		}
		ended = append(ended, list[oldest])
		ss.dropLocked(list[oldest])
		list = ss.byUser[s.name.user]
	}
	s.used = time.Now()
	ss.byName[s.name] = s
	ss.byUser[s.name.user] = append(ss.byUser[s.name.user], s)
	ss.mu.Unlock()
	for _, old := range ended {
		old.d.closeWith(errReplaced, true)
	}
}

func (ss *Sessions) remove(s *serverSession) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.byName[s.name] == s {
		ss.dropLocked(s)
	}
}

func (ss *Sessions) dropLocked(s *serverSession) {
	delete(ss.byName, s.name)
	list := ss.byUser[s.name.user]
	for i := range list {
		if list[i] == s {
			list = append(list[:i:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(ss.byUser, s.name.user)
	} else {
		ss.byUser[s.name.user] = list
	}
}

// wayQUIC is the kind of the ways over QUIC (ServerConfig.Way).
const wayQUIC = "quic"

// run serves a connection whose client can move its session: it starts a
// session, or takes one up again, and returns when the connection ends.
func (ss *Sessions) run(ctx context.Context, sec *Secured, cfg ServerConfig, handle func(context.Context, net.Conn)) {
	log := cfg.logger()
	conn := sec.conn
	if !sec.short {
		s, ok := ss.seats.take(ctx, sec.dev, cfg.name(), cfg.deviceConns, log)
		if !ok {
			sec.Close()
			return
		}
		defer s.leave()
		sec.seat = s
	}
	late := time.AfterFunc(handshakeTimeout, func() { conn.Close() })
	h, one, err := readFirst(sec.conn)
	if !cfg.OverDNS && !sec.short {
		sec.made = time.Since(sec.answered)
	}
	if one != nil && !sec.short {
		late.Stop()
		ss.joinShort(ctx, sec, cfg, one, handle)
		return
	}
	if one != nil {
		err = errProtocol // of one that is made of them already
	}
	for tries := 0; err == nil && h.join; tries++ {
		var name sessionName
		copy(name.user[:], sec.user)
		name.id = h.id
		s := ss.find(name)
		if s == nil || s.d.isClosed() {
			// Not known, or no longer: the client starts anew, over
			// the same connection.
			if tries > 0 {
				err = errProtocol
				break
			}
			if err = writeWelcome(sec.conn, welcome{status: welcomeGone}); err == nil {
				h, err = readHello(sec.conn)
			}
			continue
		}
		// The welcome goes with the first answers, in one piece.
		sec.conn.Cork(corkFor)
		if err = writeWelcome(sec.conn, welcome{welcomeJoined, s.d.hasReceived(), sec.mostSaid(cfg)}); err != nil {
			break
		}
		late.Stop()
		// The session runs under its own pass; this connection's is
		// let go, so that the user has one session and not two.
		sec.release()
		s.d.setSplit(h.split)
		w, aerr := s.d.attachWay(cutBy(sec.conn, s.pass), h.received, wayOptions{last: cfg.OverDNS, leaves: sec.leaves, pads: sec.pads, fills: sec.fills, times: sec.times, mayAsk: sec.fills, short: sec.short, instead: h.instead, made: sec.made, quic: sec.way.Kind == wayQUIC, name: cfg.name(), from: sec.way.From, sent: sec.sent, takes: sec.takes})
		if aerr != nil {
			// This way is turned away; the session goes on over the
			// ways it has.
			log.Info("a way could not carry the session", w0(cfg, sec, "err", aerr)...)
			return
		}
		sec.seat.carries(waySeated{s.d, w})
		log.Debug("a way carries the session too", w.said()...)
		detach := attach(s.pass, sec.way)
		<-w.done
		detach()
		return
	}
	if err != nil {
		late.Stop()
		log.Debug("no session", "err", err)
		sec.Close()
		return
	}

	// A new session, which keeps the pass of the connection that began it.
	var name sessionName
	copy(name.user[:], sec.user)
	name.id = h.id
	pass := sec.pass
	sec.pass = nil
	s := &serverSession{name: name, d: newDurable(serverDurable, log), pass: pass}
	s.d.split = h.split
	sec.conn.Cork(corkFor)
	if err := writeWelcome(sec.conn, welcome{status: welcomeNew, most: sec.mostSaid(cfg)}); err != nil {
		late.Stop()
		sec.Close()
		if pass != nil && pass.Done != nil {
			pass.Done()
		}
		return
	}
	late.Stop()
	s.d.onClosed = func() { ss.remove(s) }
	ss.add(s)
	w, err := s.d.attachWay(cutBy(sec.conn, pass), 0, wayOptions{last: cfg.OverDNS, leaves: sec.leaves, pads: sec.pads, fills: sec.fills, times: sec.times, short: sec.short, made: sec.made, quic: sec.way.Kind == wayQUIC, name: cfg.name(), from: sec.way.From, sent: sec.sent, takes: sec.takes})
	if err != nil {
		if pass != nil && pass.Done != nil {
			pass.Done()
		}
		return
	}
	sec.seat.carries(waySeated{s.d, w})
	log.Debug("a session begins", w.said()...)
	detach := attach(pass, sec.way)
	// What the session carries is counted once, as its streams send and
	// get it, not on each way: what a way lost and another sends again,
	// and what keeps the ways alive, is not the user's.
	rw := passed(s.d, pass)
	mux, err := smux.Server(rw, durableSmuxConfig())
	if err != nil {
		s.d.Close()
		detach()
		return
	}
	s.d.counts(mux.NumStreams)
	go func() {
		serve(ctx, mux, rw, pass, log, s.d.watch, cfg.mostStreams(), handle)
		s.d.Close()
		if pass != nil && pass.Done != nil {
			pass.Done()
		}
	}()
	<-w.done
	detach()
}

// mostSaid is what the client is told of how many connections its device may have over the
// way: nothing, of a client from before.
func (s *Secured) mostSaid(cfg ServerConfig) int {
	if !s.shorts {
		return 0
	}
	return cfg.deviceConns()
}

// w0 is what the log says of a way that is not one yet.
func w0(cfg ServerConfig, sec *Secured, attrs ...any) []any {
	return (&way{name: cfg.name(), from: sec.way.From}).said(attrs...)
}

// cutBy is a way's connection, refused once pass is cut; nothing on it is
// counted.
func cutBy(conn io.ReadWriteCloser, pass *Pass) io.ReadWriteCloser {
	if pass == nil || pass.Cut == nil {
		return conn
	}
	return &counted{rw: conn, cut: pass.Cut}
}
