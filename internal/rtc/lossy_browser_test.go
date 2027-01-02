// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/turn/v4"
)

// takingPage opens a data channel, says so, and reports in how many milliseconds a
// megabyte came after that.
const takingPage = `<!doctype html><script>
(async () => {
  const report = (s) => fetch('/result', {method: 'POST', body: s});
  try {
    const pc = new RTCPeerConnection(await (await fetch('/config')).json());
    const dc = pc.createDataChannel('data');
    dc.binaryType = 'arraybuffer';
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    const r = await fetch('/answer', {method: 'POST', body: offer.sdp});
    await pc.setRemoteDescription({type: 'answer', sdp: await r.text()});
    let got = 0, began = 0;
    dc.onopen = () => { began = performance.now(); dc.send('give'); };
    dc.onmessage = (e) => { got += e.data.byteLength; if (got >= 1048576) report('ok ' + Math.round(performance.now() - began)); };
    setTimeout(() => report('timeout ' + pc.iceConnectionState + ' ' + dc.readyState + ' ' + got), 60000);
  } catch (e) { report('error ' + e); }
})();
</script>`

// badLine stands in front of a UDP port for one client: 10 Mbit/s each way, 100 ms there
// and back, a fifth of a second of a queue, and loss of 100 packets lost.
func badLine(t *testing.T, to net.Addr, loss float64) net.Addr {
	t.Helper()
	front, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.Dial("udp4", to.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })
	const rate, late, queue = 10e6 / 8, 50 * time.Millisecond, 200 * time.Millisecond
	type packet struct {
		at time.Time
		b  []byte
	}
	way := func(read func([]byte) (int, error), write func([]byte)) {
		through := make(chan packet, 4096)
		go func() {
			for p := range through {
				time.Sleep(time.Until(p.at))
				write(p.b)
			}
		}()
		defer close(through)
		var free time.Time
		b := make([]byte, 2048)
		for {
			n, err := read(b)
			if err != nil {
				return
			}
			now := time.Now()
			if free.Before(now) {
				free = now
			}
			if free.Sub(now) > queue {
				continue
			}
			free = free.Add(time.Duration(float64(n+28) / rate * float64(time.Second)))
			if rand.Float64()*100 >= loss {
				through <- packet{free.Add(late), slices.Clone(b[:n])}
			}
		}
	}
	var mu sync.Mutex
	var client net.Addr
	go way(func(b []byte) (int, error) {
		n, from, err := front.ReadFrom(b)
		mu.Lock()
		client = from
		mu.Unlock()
		return n, err
	}, func(b []byte) { back.Write(b) })
	go way(back.Read, func(b []byte) {
		mu.Lock()
		defer mu.Unlock()
		front.WriteTo(b, client)
	})
	return front.LocalAddr()
}

// A browser takes a megabyte on lines that lose two and five packets in a hundred, straight
// from the server and through a relay. Before data channels sent by BBR it was 6 to 11 s at
// two and 15 to 19 at five; what the owner asked for is 5 and 6.
func TestABrowserOnALineThatLosesPackets(t *testing.T) {
	if testing.Short() {
		t.Skip("starts Chrome")
	}
	chrome := chromePath(t)
	for _, c := range []struct {
		loss    float64
		relayed bool
		most    time.Duration
	}{
		{2, false, 5 * time.Second}, {2, true, 5 * time.Second}, {5, false, 6 * time.Second}, {5, true, 6 * time.Second},
	} {
		t.Run(fmt.Sprintf("%v in 100, %s", c.loss, map[bool]string{false: "straight", true: "relayed"}[c.relayed]), func(t *testing.T) {
			cert, err := NewCertificate(365 * 24 * time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			fp, _ := ParseFingerprint(Fingerprint(cert.Certificate[0]))
			creds := NewCredentials()
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			srv := &Server{Credentials: creds, Certificate: cert, Handle: func(_ context.Context, conn net.Conn) {
				defer conn.Close()
				b := make([]byte, 32<<10)
				if _, err := conn.Read(b); err != nil {
					return
				}
				for range 1 << 20 / len(b) {
					if _, err := conn.Write(b); err != nil {
						return
					}
				}
				conn.Read(b)
			}}
			go srv.Serve(ctx, pc)

			at, config := pc.LocalAddr(), "{}"
			if c.relayed {
				raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				relay, err := turn.NewServer(turn.ServerConfig{Realm: "novra", AuthHandler: turn.LongTermTURNRESTAuthHandler("a-shared-secret", nil),
					PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: raw,
						RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{RelayAddress: net.IPv4(127, 0, 0, 1), Address: "127.0.0.1"},
						PermissionHandler:     func(_ net.Addr, peer net.IP) bool { return peer.IsLoopback() }}}})
				if err != nil {
					t.Fatal(err)
				}
				defer relay.Close()
				user, pass, err := turn.GenerateLongTermTURNRESTCredentials("a-shared-secret", "novra", time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				config = fmt.Sprintf(`{"iceServers":[{"urls":["turn:%s?transport=udp"],"username":%q,"credential":%q}],"iceTransportPolicy":"relay"}`,
					badLine(t, raw.LocalAddr(), c.loss), user, pass)
			} else {
				at = badLine(t, at, c.loss)
			}
			r := inChrome(t, chrome, takingPage, config, func(offer string) string {
				return Answer(creds, fp, netip.MustParseAddrPort(at.String()), OfferMid(offer))
			})
			var ms int
			if _, err := fmt.Sscanf(r, "ok %d", &ms); err != nil || !strings.HasPrefix(r, "ok ") {
				t.Fatalf("the browser: %s", r)
			}
			t.Logf("a megabyte in %d ms", ms)
			if took := time.Duration(ms) * time.Millisecond; took > c.most {
				t.Errorf("a megabyte took %v, more than %v", took, c.most)
			}
		})
	}
}
