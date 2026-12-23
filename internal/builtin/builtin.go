// SPDX-License-Identifier: AGPL-3.0-or-later

// Package builtin registers every stage implementation compiled into Novra.
package builtin

import (
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

// Specs lists the built-in stages.
var Specs = []transport.Spec{
	carrier.DNSSpec,
	carrier.DirectSpec,
	dnswire.StageSpec,
	session.NoiseKCPSpec,
	session.TLSSpec,
	session.RealitySpec,
	session.CDNSpec,
	session.XHTTPSpec,
	session.SSHSpec,
	session.ScrambledSpec,
	session.QUICSpec,
	session.WebRTCSpec,
	exit.RelaySpec,
	exit.SOCKS5Spec,
	exit.WarpWGSpec,
	exit.WarpMASQUESpec,
	exit.WarpMASQUEH2Spec,
}

// Registry returns a registry holding every built-in stage.
func Registry() *transport.Registry {
	r := transport.NewRegistry()
	for _, s := range Specs {
		if err := r.Register(s); err != nil {
			panic(err) // two built-in stages share a name: a programming error
		}
	}
	return r
}
