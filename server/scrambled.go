// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/scramble"
	"github.com/iprodev/novracore/internal/session"
)

// scrambledInbound serves sessions over TCP connections scrambled with the
// way's secret (scramble), as a quic way's packets are. Whoever does not
// hold it, or sends again what a client sent first, is read from and never
// answered, as by a server that waits for the rest. It is a connection's
// first packet that is looked at, and nothing after it, as a reality way's
// hello is.
type scrambledInbound struct {
	secret  string
	seen    *replays
	now     func() time.Time
	session session.ServerConfig
	handle  func(context.Context, net.Conn)
	log     *slog.Logger
	// silence is for how long one that is not answered is read from:
	// between the two, at random.
	silence [2]time.Duration
	// silent has room for those read from and not answered.
	silent chan struct{}
}

const (
	// scrambledWindow is how far a client's clock may be from the server's.
	scrambledWindow = 6 * time.Hour
	// scrambledKept bounds the first packets remembered against replays.
	scrambledKept = 1 << 18
)

// silentMost is how many connections are read from and not answered at
// once; the others are closed.
const silentMost = 1024

func newScrambledInbound(in Inbound, cfg session.ServerConfig, handle func(context.Context, net.Conn), now func() time.Time, log *slog.Logger) *scrambledInbound {
	return &scrambledInbound{secret: in.Secret, seen: newReplays(scrambledWindow, scrambledKept), now: now, session: cfg, handle: handle, log: log,
		silence: [2]time.Duration{40 * time.Second, 3 * time.Minute}, silent: make(chan struct{}, silentMost)}
}

func (x *scrambledInbound) serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		conn, err := ln.Accept()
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
		go x.conn(ctx, conn)
	}
}

// fresh reports whether a connection whose first packet has this nonce and
// clock is to be taken: the clock is not too far off, and it was not sent
// before.
func (x *scrambledInbound) fresh(nonce []byte, clock time.Time) bool {
	if d := x.now().Sub(clock); d > scrambledWindow || d < -scrambledWindow {
		x.log.Debug("a client's clock is too far off", "by", d.String())
		return false
	}
	if !x.seen.first(nonce, x.now()) {
		x.log.Debug("a first packet seen before")
		return false
	}
	return true
}

func (x *scrambledInbound) conn(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	// How long it is read from before it is given up is drawn before
	// anything comes, and is the same whatever does: a connection that says
	// nothing, one that stops half way, and one that says something else
	// are closed alike.
	raw.SetDeadline(time.Now().Add(x.silence[0] + rand.N(x.silence[1]-x.silence[0]+1)))
	secured, err := session.Handshake(scramble.Server(raw, x.secret, x.fresh), x.session)
	if err != nil {
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			// One who holds the secret, and was told.
			x.log.Debug("refused", "reason", refused.Reason)
			return
		}
		x.log.Debug("no session inside: not answered", "from", raw.RemoteAddr().String())
		x.sayNothing(raw)
		return
	}
	raw.SetDeadline(time.Time{})
	session.Run(ctx, secured, x.session, x.handle)
}

// sayNothing reads from raw until it ends, or its deadline passes.
func (x *scrambledInbound) sayNothing(raw net.Conn) {
	select {
	case x.silent <- struct{}{}:
		defer func() { <-x.silent }()
		io.Copy(io.Discard, raw)
	default:
	}
}
