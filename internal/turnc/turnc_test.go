// SPDX-License-Identifier: AGPL-3.0-or-later

package turnc

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/pion/turn/v4"
)

const secret = "a-shared-secret"

// relay is a TURN server on the loopback, over UDP and TCP on one port,
// that relays to the loopback alone.
func relay(t *testing.T) (udp, tcp string) {
	t.Helper()
	// UDP and TCP on one port: one whose TCP side is taken is let go.
	var pc net.PacketConn
	var ln net.Listener
	for i := 0; ln == nil; i++ {
		var err error
		if pc, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ln, err = net.Listen("tcp4", pc.LocalAddr().String()); err != nil {
			pc.Close()
			if i == 20 {
				t.Fatal(err)
			}
		}
	}
	gen := func() turn.RelayAddressGenerator {
		return &turn.RelayAddressGeneratorStatic{RelayAddress: net.IPv4(127, 0, 0, 1), Address: "127.0.0.1"}
	}
	only := func(_ net.Addr, peer net.IP) bool { return peer.IsLoopback() }
	s, err := turn.NewServer(turn.ServerConfig{
		Realm:             "novra",
		AuthHandler:       turn.LongTermTURNRESTAuthHandler(secret, nil),
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: pc, RelayAddressGenerator: gen(), PermissionHandler: only}},
		ListenerConfigs:   []turn.ListenerConfig{{Listener: ln, RelayAddressGenerator: gen(), PermissionHandler: only}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return pc.LocalAddr().String(), ln.Addr().String()
}

// echo answers each datagram with itself.
func echo(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func creds(t *testing.T) Credentials {
	user, pass, err := turn.GenerateLongTermTURNRESTCredentials(secret, "novra", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return Credentials{Username: user, Password: pass}
}

func roundTrips(t *testing.T, c *Conn) {
	t.Helper()
	buf := make([]byte, 2048)
	for i := range 20 {
		msg := bytes.Repeat([]byte{byte(i)}, 100+i*50)
		c.WriteTo(msg, nil)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := c.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], msg) {
			t.Fatalf("packet %d: %d bytes back, %v", i, n, err)
		}
		if i == 2 {
			// The channel is bound a moment after the first packets.
			time.Sleep(200 * time.Millisecond)
		}
	}
	if !c.bound.Load() {
		t.Error("the channel was not bound")
	}
}

func TestOverUDPAndTCP(t *testing.T) {
	udp, tcp := relay(t)
	peer := echo(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ra, _ := net.ResolveUDPAddr("udp4", udp)
	c, err := Dial(ctx, OverUDP(pc, ra), creds(t), peer)
	if err != nil {
		t.Fatal(err)
	}
	if c.Relayed() == nil || !c.Relayed().IP.IsLoopback() {
		t.Errorf("relayed from %v", c.Relayed())
	}
	roundTrips(t, c)
	c.Close()

	conn, err := net.Dial("tcp4", tcp)
	if err != nil {
		t.Fatal(err)
	}
	c, err = Dial(ctx, OverStream(conn), creds(t), peer)
	if err != nil {
		t.Fatal(err)
	}
	roundTrips(t, c)
	c.Close()
}

func TestWrongCredentials(t *testing.T) {
	udp, _ := relay(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ra, _ := net.ResolveUDPAddr("udp4", udp)
	cr := creds(t)
	cr.Password = "not it"
	if _, err := Dial(ctx, OverUDP(pc, ra), cr, echo(t)); !errors.Is(err, ErrRefused) {
		t.Fatalf("wrong credentials: %v", err)
	}
}
