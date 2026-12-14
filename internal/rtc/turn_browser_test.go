// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/pion/turn/v4"
)

// turnLog keeps what a TURN server is sent.
type turnLog struct {
	net.PacketConn
	mu   sync.Mutex
	seen [][]byte
}

func (l *turnLog) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := l.PacketConn.ReadFrom(b)
	if err == nil && len(l.seen) < 12 {
		l.mu.Lock()
		l.seen = append(l.seen, append([]byte(nil), b[:n]...))
		l.mu.Unlock()
	}
	return n, a, err
}

// TestABrowserThroughARelay has Chrome reach the server through a TURN
// relay alone, as a WebView given relays does.
func TestABrowserThroughARelay(t *testing.T) {
	if testing.Short() {
		t.Skip("starts Chrome")
	}
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log := &turnLog{PacketConn: raw}
	user, pass, err := turn.GenerateLongTermTURNRESTCredentials("a-shared-secret", "novra", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var relayed sync.Map
	srv, err := turn.NewServer(turn.ServerConfig{
		Realm:       "novra",
		AuthHandler: turn.LongTermTURNRESTAuthHandler("a-shared-secret", nil),
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: log,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.IPv4(127, 0, 0, 1), Address: "127.0.0.1",
			},
			PermissionHandler: func(_ net.Addr, peer net.IP) bool {
				relayed.Store(peer.String(), true)
				return peer.IsLoopback()
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	config := fmt.Sprintf(`{"iceServers":[{"urls":["turn:%s?transport=udp"],"username":%q,"credential":%q}],"iceTransportPolicy":"relay"}`,
		raw.LocalAddr(), user, pass)
	pc := browserTo(t, config, nil)
	if _, ok := relayed.Load("127.0.0.1"); !ok {
		t.Error("the relay was not asked to send to the server")
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if len(pc.dtls) == 0 {
		t.Error("no DTLS came to the server")
	}
	if os.Getenv("NOVRA_CAPTURE") != "" {
		log.mu.Lock()
		for _, m := range log.seen {
			t.Logf("to the relay: %s", hex.EncodeToString(m))
		}
		log.mu.Unlock()
	}
}
