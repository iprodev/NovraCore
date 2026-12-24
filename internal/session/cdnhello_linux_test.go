// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/transport"
)

// Where a decoy arrives the server answers it, and not what it stands for. The
// next goes through a router fewer, until as few as can be are too many: none
// goes any more, and the first message goes as it is. A distance that was set is
// not tried twice.
func TestADecoyThatArrives(t *testing.T) {
	const host = "cdn.novra.test"
	port, ca := fakeCDN(t, "127.0.0.1", host)
	at, err := transport.ParseAddress(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	// On the loopback all of them arrive, however few routers they are to go
	// through.
	known := decoy.NewKnown(decoy.Kept{Roads: map[string]decoy.Road{"127.0.0.0/24": {Far: 20, At: time.Now(), Less: 2}}}, nil, nil)
	ways := transport.CDNWays{Names: []string{"a.example.test", "b.example.test", "c.example.test"}, Known: known, TTL: 5}
	st, err := newCDN(t.Context(), transport.Env{Logger: slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug})), CDN: func() transport.CDNWays { return ways }}, carrier.Direct{},
		cdnOpts(t, map[string]any{"host": host, "server": at.String(), "ca": ca, "hello": map[string]any{"as": "decoy"}}))
	if err != nil {
		t.Fatal(err)
	}
	s := st.(*CDN)
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	if _, _, err := s.behindDecoy(ctx, at, nil); !errors.Is(err, errArrived) {
		t.Errorf("with a distance that was set: %v", err)
	}
	if less := known.Kept().Roads["127.0.0.0/24"].Less; less != 2 || known.Rests() {
		t.Errorf("a distance that was set taught of the one measured: %d fewer", less)
	}

	// Measured, all of it is found in one try, and that is made as it is then.
	ways.TTL = 0
	conn, _, err := s.behindDecoy(ctx, at, nil)
	if err != nil {
		t.Fatalf("with a distance that is measured: %v", err)
	}
	conn.Close()
	if c, ok := conn.(shownConn); ok || !known.Rests() {
		t.Errorf("behind %s, where none is to go; known not to get there: %v", c.name, known.Rests())
	}
	if left := known.Order(ways.Names); left[0] != "a.example.test" || !known.Left(ways.Names) {
		t.Errorf("the names were blamed: %v", left)
	}
}
