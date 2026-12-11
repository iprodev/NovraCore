// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"context"
	"encoding/json"
	"fmt"
	"net"

	"github.com/iprodev/novracore/internal/transport"
)

// StageName is the name of the DNS wire stage in profiles.
const StageName = "dns"

// StageSpec registers the DNS wire stage: it turns a link to resolvers into
// a link to the tunnel server.
var StageSpec = transport.Spec{
	Kind:     transport.KindWire,
	Name:     StageName,
	Requires: transport.CapLink,
	Provides: transport.CapLink,
	New:      newStage,
}

// stageOptions are the profile options of the wire stage.
type stageOptions struct {
	Profile string `json:"profile"`
	Zone    string `json:"zone"`
	// Stealth makes query names shorter and their labels irregular, at
	// the cost of most of the upstream capacity.
	Stealth bool `json:"stealth"`
	// Record is the type of record answers come in: txt (the default),
	// aaaa, a, or auto: each resolver asked in the roomiest of them it
	// lets through.
	Record string `json:"record"`
}

type stage struct {
	below transport.Linker
	cfg   ClientConfig
}

func newStage(_ context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	linker, ok := below.(transport.Linker)
	if !ok {
		return nil, fmt.Errorf("dnswire: stage below (%T) offers no link", below)
	}
	var opts stageOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	zone, err := ParseZone(opts.Zone)
	if err != nil {
		return nil, err
	}
	profile, err := ProfileByName(opts.Profile)
	if err != nil {
		return nil, err
	}
	auto := opts.Record == "auto"
	record := RecordTXT
	if !auto {
		if record, err = RecordByName(opts.Record); err != nil {
			return nil, err
		}
	}
	logger := env.Logger
	if logger != nil {
		logger = logger.With("component", "dnswire", "zone", zone.String())
	}
	return &stage{below: linker, cfg: ClientConfig{Zone: zone, Profile: profile, Stealth: opts.Stealth, Record: record, Auto: auto, Logger: logger}}, nil
}

func (s *stage) Name() string                       { return StageName }
func (s *stage) Capabilities() transport.Capability { return transport.CapLink }
func (s *stage) Close() error                       { return nil }

// OpenLink opens a link from the stage below and runs a tunnel client over
// it. Each link has its own client ID.
func (s *stage) OpenLink(ctx context.Context) (net.PacketConn, error) {
	link, err := s.below.OpenLink(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := NewClientConn(link, s.cfg)
	if err != nil {
		link.Close()
		return nil, err
	}
	return conn, nil
}
