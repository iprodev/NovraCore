// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/iprodev/novracore/internal/testpeer"
)

// The handshake Probe builds by hand is WireGuard's: a real WireGuard peer
// answers it, and its response verifies.
func TestProbeAgainstWireGuard(t *testing.T) {
	private, public := testpeer.WireGuardKeys(t)
	reserved := [3]byte{4, 5, 6}
	peer := testpeer.StartWireGuard(t, public, reserved)
	endpoint := netip.MustParseAddrPort(peer.Endpoint)
	p := &Prober{PrivateKey: private, PeerPublicKey: peer.Public, Reserved: reserved}

	for i := 0; i < 3; i++ {
		// Again and again, but not at once: a WireGuard responder
		// ignores a peer's handshakes within 20 ms of the last one.
		time.Sleep(2 * probeInterval)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		rtt, err := p.Probe(ctx, endpoint)
		cancel()
		if err != nil || rtt <= 0 || rtt > time.Second {
			t.Fatalf("probe %d of a WireGuard peer: %v after %v", i, err, rtt)
		}
	}
	if n := peer.WrongReserved(); n != 0 {
		t.Errorf("%d handshakes reached the peer without the reserved bytes", n)
	}

	short := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 300*time.Millisecond)
	}
	// A device the peer does not know gets no answer.
	stranger, _ := testpeer.WireGuardKeys(t)
	ctx, cancel := short()
	_, err := (&Prober{PrivateKey: stranger, PeerPublicKey: peer.Public, Reserved: reserved}).Probe(ctx, endpoint)
	cancel()
	if !errors.Is(err, ErrNoHandshake) {
		t.Errorf("probe with a key the peer does not know: %v", err)
	}
	// Nor does a handshake meant for another peer's key.
	_, otherPeer := testpeer.WireGuardKeys(t)
	ctx, cancel = short()
	_, err = (&Prober{PrivateKey: private, PeerPublicKey: otherPeer, Reserved: reserved}).Probe(ctx, endpoint)
	cancel()
	if !errors.Is(err, ErrNoHandshake) {
		t.Errorf("probe for the wrong peer key: %v", err)
	}
	// A socket that says nothing.
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	ctx, cancel = short()
	_, err = p.Probe(ctx, silent.LocalAddr().(*net.UDPAddr).AddrPort())
	cancel()
	if !errors.Is(err, ErrNoHandshake) {
		t.Errorf("probe of a silent socket: %v", err)
	}
	// A socket that answers with something that is not the response.
	junk, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer junk.Close()
	go func() {
		buf := make([]byte, 256)
		for {
			n, from, err := junk.ReadFrom(buf)
			if err != nil {
				return
			}
			// A response-shaped message for the right index, made up.
			forged := make([]byte, wgResponseSize)
			forged[0] = wgResponse
			copy(forged[8:12], buf[4:8])
			junk.WriteTo(buf[:n], from)
			junk.WriteTo(forged, from)
		}
	}()
	ctx, cancel = short()
	_, err = p.Probe(ctx, junk.LocalAddr().(*net.UDPAddr).AddrPort())
	cancel()
	if err == nil || errors.Is(err, ErrNoHandshake) {
		t.Errorf("probe answered by a forged response: %v, want it refused", err)
	}
	// Keys of the wrong size.
	if _, err := (&Prober{PrivateKey: private[:8], PeerPublicKey: peer.Public}).Probe(context.Background(), endpoint); err == nil {
		t.Error("probed with a short key")
	}
}

func TestScanAndCandidates(t *testing.T) {
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	good := netip.MustParseAddrPort(peer.Endpoint)
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	quiet := silent.LocalAddr().(*net.UDPAddr).AddrPort()
	closed := netip.MustParseAddrPort("127.0.0.1:1")

	got := map[netip.AddrPort]ScanResult{}
	Scan(context.Background(), []netip.AddrPort{quiet, good, closed},
		&Prober{PrivateKey: private, PeerPublicKey: peer.Public}, 300*time.Millisecond,
		func(r ScanResult) { got[r.Endpoint] = r })
	if len(got) != 3 || got[good].Err != nil || got[good].RTT <= 0 || got[quiet].Err == nil || got[closed].Err == nil {
		t.Errorf("scan results %+v", got)
	}

	// Many addresses of WARP may lead to one machine. Probes of the same
	// peer still get through when they are paced; sent at once, a
	// WireGuard responder would ignore all but the first.
	time.Sleep(2 * probeInterval)
	answered := 0
	Scan(context.Background(), []netip.AddrPort{good, good, good, good, good, good, good, good},
		&Prober{PrivateKey: private, PeerPublicKey: peer.Public}, time.Second,
		func(r ScanResult) {
			if r.Err == nil {
				answered++
			}
		})
	if answered < 7 {
		t.Errorf("%d of 8 paced probes of one peer answered", answered)
	}

	list := "162.159.192.1:2408, 162.159.192.2  # a bare address means every port\n192.0.2.0/30\n# nothing here\n[2606:4700:100::1]:500 162.159.192.1:2408\n"
	parsed, err := ParseEndpoints(strings.NewReader(list), EndpointPorts)
	if err != nil || len(parsed) != 1+4+4*4+1 || parsed[0].String() != "162.159.192.1:2408" || parsed[1].String() != "162.159.192.2:2408" {
		t.Errorf("ParseEndpoints: %d endpoints, %v: %v", len(parsed), err, parsed)
	}
	for _, bad := range []string{"engage.cloudflareclient.com:2408", "162.159.192.1:0", "10.0.0.0/8", "162.159.192.300"} {
		if _, err := ParseEndpoints(strings.NewReader(bad), EndpointPorts); err == nil {
			t.Errorf("ParseEndpoints accepted %q", bad)
		}
	}

	all := Candidates(0)
	if len(all) != 2*254*len(EndpointPorts) {
		t.Errorf("%d candidates in all", len(all))
	}
	seen := map[netip.AddrPort]bool{}
	for _, c := range all {
		in := false
		for _, r := range endpointRanges {
			in = in || r.Contains(c.Addr())
		}
		last := c.Addr().As4()[3]
		if !in || last == 0 || last == 255 || seen[c] {
			t.Fatalf("candidate %s", c)
		}
		seen[c] = true
	}
	if some := Candidates(50); len(some) != 50 {
		t.Errorf("Candidates(50) returned %d", len(some))
	}

	// For MASQUE, the addresses clients are sent to come first, on every
	// port: where the usual port is blocked, those are the ones to try.
	masque := MASQUECandidates(0)
	if len(masque) != 2*254*len(MASQUEPorts) {
		t.Errorf("%d MASQUE candidates in all", len(masque))
	}
	seen = map[netip.AddrPort]bool{}
	for i, c := range masque {
		in := false
		for _, r := range masqueRanges {
			in = in || r.Contains(c.Addr())
		}
		last := c.Addr().As4()[3]
		if !in || last == 0 || last == 255 || seen[c] {
			t.Fatalf("MASQUE candidate %s", c)
		}
		seen[c] = true
		if known := c.Addr() == masqueHosts[0] || c.Addr() == masqueHosts[1]; known != (i < 2*len(MASQUEPorts)) {
			t.Fatalf("MASQUE candidate %d is %s", i, c)
		}
	}
	if masque[0].String() != "162.159.198.1:443" || masque[1].String() != "162.159.198.2:443" || masque[2].Port() != 500 {
		t.Errorf("the first MASQUE candidates: %v", masque[:3])
	}
	if some := MASQUECandidates(20); len(some) != 20 || some[13].Addr() != masqueHosts[1] || some[14].Addr() == masqueHosts[0] {
		t.Errorf("MASQUECandidates(20): %v", some)
	}
	// A bare address in a list means the ports of the tunnel asked about.
	parsed, err = ParseEndpoints(strings.NewReader("162.159.198.1"), MASQUEPorts)
	if err != nil || len(parsed) != len(MASQUEPorts) || parsed[0].Port() != 443 || parsed[6].Port() != 8095 {
		t.Errorf("ParseEndpoints for MASQUE: %v, %v", parsed, err)
	}
}

// dropFirst passes datagrams between its clients and target, except the
// first handshake initiation from each client: a datagram lost on the way.
func dropFirst(t *testing.T, target string) netip.AddrPort {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	to, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	backs := map[string]*net.UDPConn{}
	dropped := map[string]bool{}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			key := from.String()
			if n == wgInitiationSize && buf[0] == wgInitiation && !dropped[key] {
				dropped[key] = true
				continue
			}
			back := backs[key]
			if back == nil {
				if back, err = net.DialUDP("udp", nil, to); err != nil {
					return
				}
				backs[key] = back
				t.Cleanup(func() { back.Close() })
				go func(back *net.UDPConn, client *net.UDPAddr) {
					reply := make([]byte, 2048)
					for {
						n, err := back.Read(reply)
						if err != nil {
							return
						}
						front.WriteToUDP(reply[:n], client)
					}
				}(back, from)
			}
			back.Write(buf[:n])
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).AddrPort()
}

// cookieStandIn answers every handshake initiation with a cookie reply, as
// an endpoint under load does, sealed as WireGuard seals one for the peer
// key given; or, with forged, sealed with nothing it can be checked by.
func cookieStandIn(t *testing.T, peerPublic []byte, forged bool) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	key := blake2s.Sum256(append([]byte(wgLabelCookie), peerPublic...))
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n != wgInitiationSize || buf[0] != wgInitiation {
				continue
			}
			reply := make([]byte, 8+wgCookieNonce, wgCookieSize)
			reply[0] = wgCookieReply
			copy(reply[4:8], buf[4:8])
			rand.Read(reply[8:])
			cookie := make([]byte, 16)
			rand.Read(cookie)
			if forged {
				reply = append(reply, make([]byte, 32)...)
			} else {
				reply = aead.Seal(reply, reply[8:8+wgCookieNonce], cookie, buf[wgMAC1Position:wgMAC1Position+wgMACSize])
			}
			conn.WriteToUDP(reply, from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// A handshake that is lost is sent again, once, when the prober is told
// to; and an endpoint that answers with a cookie reply sealed for this
// handshake is said to be under load, one with any other cookie reply not
// to answer at all.
func TestProbeAgainAndCookies(t *testing.T) {
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	lossy := dropFirst(t, peer.Endpoint)

	p := &Prober{PrivateKey: private, PeerPublicKey: peer.Public}
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	_, err := p.Probe(ctx, lossy)
	cancel()
	if !errors.Is(err, ErrNoHandshake) {
		t.Fatalf("with the handshake lost and not sent again: %v", err)
	}
	time.Sleep(2 * probeInterval)
	p.Resend = 300 * time.Millisecond
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	rtt, err := p.Probe(ctx, lossy)
	cancel()
	if err != nil || rtt <= 0 || rtt > time.Second {
		t.Fatalf("with the handshake sent again: %v after %v", err, rtt)
	}
	// Straight to the peer, sent again or not, one answer.
	time.Sleep(2 * probeInterval)
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	_, err = p.Probe(ctx, netip.MustParseAddrPort(peer.Endpoint))
	cancel()
	if err != nil {
		t.Fatalf("straight to the peer: %v", err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	rtt, err = p.Probe(ctx, cookieStandIn(t, peer.Public, false))
	cancel()
	if !errors.Is(err, ErrUnderLoad) || rtt <= 0 {
		t.Errorf("a cookie reply for this handshake: %v after %v", err, rtt)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 600*time.Millisecond)
	_, err = p.Probe(ctx, cookieStandIn(t, peer.Public, true))
	cancel()
	if !errors.Is(err, ErrNoHandshake) {
		t.Errorf("a cookie reply that is not sealed for this handshake: %v", err)
	}
	// One sealed for another peer's key is not this endpoint's either.
	_, other := testpeer.WireGuardKeys(t)
	ctx, cancel = context.WithTimeout(context.Background(), 600*time.Millisecond)
	_, err = p.Probe(ctx, cookieStandIn(t, other, false))
	cancel()
	if !errors.Is(err, ErrNoHandshake) {
		t.Errorf("a cookie reply sealed for another peer: %v", err)
	}
}
