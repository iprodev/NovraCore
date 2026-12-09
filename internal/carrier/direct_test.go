// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

func TestDirect(t *testing.T) {
	ctx := context.Background()
	st, err := DirectSpec.New(ctx, transport.Env{}, nil, json.RawMessage(`{"type":"direct"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Capabilities().Has(transport.CapStream | transport.CapDatagram) {
		t.Errorf("capabilities %v", st.Capabilities())
	}
	if _, err := DirectSpec.New(ctx, transport.Env{}, nil, json.RawMessage(`{"mark":1}`)); err == nil {
		t.Error("accepted an unknown option")
	}

	// A stream.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			io.Copy(c, c)
			c.Close()
		}
	}()
	dst, _ := transport.ParseAddress(ln.Addr().String())
	stream, err := st.(transport.StreamDialer).DialStream(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stream.Write([]byte("hello"))
	buf := make([]byte, 16)
	if n, err := io.ReadFull(stream, buf[:5]); err != nil || string(buf[:n]) != "hello" {
		t.Errorf("stream echo %q, %v", buf[:n], err)
	}

	// Datagrams, to and from one peer.
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			echo.WriteTo(bytes.ToUpper(b[:n]), from)
		}
	}()
	dst, _ = transport.ParseAddress(echo.LocalAddr().String())
	pc, err := st.(transport.PacketDialer).DialPacket(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	pc.SetDeadline(time.Now().Add(3 * time.Second))
	// The address is ignored: the socket has its peer.
	if _, err := pc.WriteTo([]byte("ping"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9}); err != nil {
		t.Fatal(err)
	}
	n, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "PING" {
		t.Errorf("datagram echo %q, %v", buf[:n], err)
	}
	if _, ok := from.(transport.PeerAddr); !ok {
		t.Errorf("ReadFrom address %v", from)
	}
}
