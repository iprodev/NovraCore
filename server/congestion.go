// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
)

// A way over TCP carries a session's bytes as one stream, which, where
// packets are lost, as on the networks of the countries that censor, its
// congestion control slows: CUBIC, the one Linux uses unless told
// otherwise, takes each loss for a full path and halves; BBR sends at what
// the path was seen to carry. Measured through a link of 20 Mbit/s that
// lost packets at random, a download over the TLS way: 1.9 against 17.2
// Mbit/s at 1 % loss and 100 ms, 0.5 against 11.1 at 2 % and 150 ms.
//
// So the server's ways over TCP ask for BBR for their connections, where
// the system lets a program choose it: on Linux, with the module tcp_bbr
// loaded and "bbr" among net.ipv4.tcp_allowed_congestion_control (as
// NovraServer's installer sets it); else the system's own is used. Nothing
// else on the machine changes. NOVRA_TCP_CONGESTION names another
// ("system": the system's own).

// congestionWanted is the congestion control the ways ask for; "" the
// system's own.
func congestionWanted() string {
	switch c := strings.TrimSpace(os.Getenv("NOVRA_TCP_CONGESTION")); c {
	case "":
		return "bbr"
	case "system":
		return ""
	default:
		return c
	}
}

// congestionMissing is said once: that the ways cannot have what they ask
// for.
var congestionMissing sync.Once

// listenTCP listens on addr for a way over TCP whose connections use the
// congestion control asked for where they may (congestionWanted), and
// says which they use.
func listenTCP(addr string, log *slog.Logger) (net.Listener, string, error) {
	want := congestionWanted()
	if want == "" {
		ln, err := net.Listen("tcp", addr)
		return ln, "", err
	}
	var chosen error
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		if err := c.Control(func(fd uintptr) { chosen = setCongestion(fd, want) }); err != nil {
			chosen = err
		}
		return nil
	}}
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, "", err
	}
	if chosen != nil {
		congestionMissing.Do(func() {
			log.Info("the ways over TCP cannot have the congestion control they ask for, and use the system's: they carry less where packets are lost; NovraServer's installer makes BBR available", "asked", want, "err", chosen)
		})
		return ln, "", nil
	}
	return ln, want, nil
}

// ccName names a way's congestion control in its log line.
func ccName(cc string) string {
	if cc == "" {
		return "the system's"
	}
	return cc
}
