// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/scramble"
	"github.com/iprodev/novracore/internal/transport"
)

// ScrambledName is the name of the session over scrambled TCP in profiles.
const ScrambledName = "scrambled"

// ScrambledSpec registers the session over TCP scrambled as the quic way's
// packets are (scramble): random from the first byte to the last, or, in the
// second form, all but the first packet.
var ScrambledSpec = transport.Spec{
	Kind:     transport.KindSession,
	Name:     ScrambledName,
	Requires: transport.CapStream,
	Provides: transport.CapTunnel,
	New:      newScrambled,
}

// ScrambledSecretLeast is how long the secret is at least.
const ScrambledSecretLeast = 16

type scrambledOptions struct {
	Server string `json:"server"`
	// Secret is what the way is scrambled with, the same for every user.
	Secret string `json:"secret"`
	// First is what the first packet is like: scramble.FirstUneven for the
	// second form; "" for the first, random as the rest.
	First     string `json:"first"`
	ServerKey string `json:"server_key"`
	UserKey   string `json:"user_key"`
}

// Scrambled is the client side of the session over scrambled TCP.
type Scrambled struct {
	tunnel
	below  transport.StreamDialer
	server transport.Address
	secret string
	client func(net.Conn, string) *scramble.Conn
	keys   keys
}

func newScrambled(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	dialer, ok := below.(transport.StreamDialer)
	if !ok || !below.Capabilities().Has(transport.CapStream) {
		return nil, fmt.Errorf("session: stage below (%T) carries no streams", below)
	}
	var opts scrambledOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	server, err := transport.ParseAddress(opts.Server)
	if err != nil {
		return nil, fmt.Errorf("%w: session scrambled: server: %v", transport.ErrBadOptions, err)
	}
	if len(opts.Secret) < ScrambledSecretLeast {
		return nil, fmt.Errorf("%w: session scrambled: secret: %d characters at least", transport.ErrBadOptions, ScrambledSecretLeast)
	}
	client := scramble.Client
	switch opts.First {
	case "":
	case scramble.FirstUneven:
		client = scramble.Uneven
	default:
		return nil, fmt.Errorf("%w: session scrambled: first: %q is not %s", transport.ErrBadOptions, opts.First, scramble.FirstUneven)
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &Scrambled{below: dialer, server: server, secret: opts.Secret, client: client, keys: ks}
	s.tunnel.setup(ScrambledName, s.dial, env, s.keys, logger.With("component", ScrambledName))
	return s, nil
}

func (s *Scrambled) Name() string                       { return ScrambledName }
func (s *Scrambled) Capabilities() transport.Capability { return transport.CapTunnel }

func (s *Scrambled) dial(ctx context.Context) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	raw, err := s.below.DialStream(ctx, s.server)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		raw.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { raw.SetDeadline(time.Now()) })
	conn := s.client(phase.Answering(ctx, raw), s.secret)
	secure, agreed, err := s.keys.secure(conn)
	stop()
	raw.SetDeadline(time.Time{})
	if err != nil {
		raw.Close()
		return nil, handshakeError(ctx, err)
	}
	phase.Mark(ctx, phase.Handshake)
	return (&leg{conn: secure, raw: conn, close: func() { raw.Close() }}).agreedOn(agreed), nil
}
