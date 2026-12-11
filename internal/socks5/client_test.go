// SPDX-License-Identifier: AGPL-3.0-or-later

package socks5

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// directStreams and directPackets reach destinations from this machine.
type directStreams struct{}

func (directStreams) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", dst.String())
}

type directPackets struct{}

func (directPackets) DialPacket(ctx context.Context, dst transport.Address) (net.PacketConn, error) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(dst.String())))
	if err != nil {
		return nil, err
	}
	return connected{conn}, nil
}

// connected is a connected UDP socket that ignores where WriteTo says.
type connected struct{ *net.UDPConn }

func (c connected) WriteTo(b []byte, _ net.Addr) (int, error) { return c.UDPConn.Write(b) }

func echoTCP(t *testing.T) transport.Address {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	a, _ := transport.ParseAddress(ln.Addr().String())
	return a
}

func echoUDP(t *testing.T) transport.Address {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	a, _ := transport.ParseAddress(pc.LocalAddr().String())
	return a
}

// The client reaches destinations through a proxy that asks for a name
// and password: over TCP, and over UDP through the proxy's relay; a wrong
// password and a refused destination are told apart.
func TestClientThroughAProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	srv := &Server{Dialer: directStreams{}, PacketDialer: directPackets{}, Username: "hemn", Password: "s3cret"}
	go func() { srv.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	c := &Client{Server: ln.Addr().String(), Username: "hemn", Password: "s3cret"}
	dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dcancel()

	conn, err := c.DialStream(dctx, echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := bytes.Repeat([]byte("novra"), 4000)
	go conn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("the echo over TCP: %v", err)
	}
	conn.Close()

	pc, err := c.DialPacket(dctx, echoUDP(t))
	if err != nil {
		t.Fatal(err)
	}
	pc.SetDeadline(time.Now().Add(5 * time.Second))
	for i := range 3 {
		if _, err := pc.Write([]byte{'a' + byte(i)}); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, err := pc.Read(buf)
		if err != nil || string(buf[:n]) != "echo:"+string(rune('a'+i)) {
			t.Fatalf("the echo over UDP: %q, %v", buf[:n], err)
		}
	}
	pc.Close()

	wrong := &Client{Server: ln.Addr().String(), Username: "hemn", Password: "guess"}
	if _, err := wrong.DialStream(dctx, echoTCP(t)); !errors.Is(err, ErrAuth) {
		t.Errorf("a wrong password: %v", err)
	}
	closed, _ := transport.ParseAddress("127.0.0.1:1")
	_, err = c.DialStream(dctx, closed)
	var de *transport.DialError
	if !errors.As(err, &de) || de.Code == transport.DialOK {
		t.Errorf("a refused destination: %v", err)
	}
}
