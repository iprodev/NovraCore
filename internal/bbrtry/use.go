// SPDX-License-Identifier: AGPL-3.0-or-later

// Package bbrtry has a QUIC connection of the changed quic-go (github.com/apernet/quic-go) go
// by BBR in the place of Reno. It is for measuring alone, and goes into no release: the
// folders bbr and common are Hysteria's, of core v2.14.2-0.20261224232857-74e551a6d195, under
// the licence beside this file. It is built with a workspace that has quic-go.patch, beside
// this file too, on that quic-go:
//
//	replace github.com/apernet/quic-go => ../quic-go
package bbrtry

import (
	"os"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/congestion"

	"github.com/iprodev/novracore/internal/bbrtry/bbr"
)

// Use has conn go by BBR where NOVRA_QUIC_CC says bbr; else it is left with Reno. QUIC_MOVE
// says what becomes of it once the peer's port changed: with anew it is BBR from the start
// again, with keep what it learned is kept (quic-go.patch), else Reno, as the changed quic-go
// has it.
func Use(conn *quic.Conn) {
	if os.Getenv("NOVRA_QUIC_CC") != "bbr" {
		return
	}
	anew := func() congestion.CongestionControl {
		size := min(conn.InitialPacketSize(), bbr.GetInitialPacketSize(conn.RemoteAddr()))
		return bbr.NewBbrSender(bbr.DefaultClock{}, size, bbr.ProfileStandard)
	}
	conn.SetCongestionControl(anew())
	if os.Getenv("QUIC_MOVE") == "anew" {
		conn.RemakeCongestionControl(anew)
	}
}
