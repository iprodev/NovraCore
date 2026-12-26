// SPDX-License-Identifier: AGPL-3.0-or-later

package wire

import (
	"context"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

func TestPacketsOfATCPConnection(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the system does not tell")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			io.Copy(c, c)
		}
	}()
	var m Meter
	ctx := With(context.Background(), &m)
	if _, ok := m.Count(); ok {
		t.Error("counted with nothing noted")
	}
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	TCP(ctx, conn)
	TCP(context.Background(), conn) // nowhere to note it
	for range 20 {
		conn.Write([]byte("hello"))
		io.ReadFull(conn, make([]byte, 5))
	}
	if p, ok := m.Count(); !ok || p.PacketsUp < 20 || p.PacketsDown < 20 || p.PacketsUp > 60 || p.BytesUp < 100 || p.BytesDown != 100 {
		t.Errorf("20 there and back: %+v %v", p, ok)
	}
	conn.Close()
	if p, ok := m.Count(); ok {
		t.Errorf("counted once closed: %+v", p)
	}
}

func TestDatagramsAreCounted(t *testing.T) {
	a, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var m Meter
	if Datagrams(context.Background(), a) != a {
		t.Error("wrapped with no meter")
	}
	pc := Datagrams(With(context.Background(), &m), a)
	for range 3 {
		pc.WriteTo([]byte("x"), b.LocalAddr())
	}
	b.WriteTo([]byte("y"), a.LocalAddr())
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	pc.ReadFrom(make([]byte, 10))
	if p, ok := m.Count(); !ok || p != (Count{PacketsUp: 3, PacketsDown: 1, BytesUp: 3, BytesDown: 1, Passed: 4}) {
		t.Errorf("%+v %v", p, ok)
	}
}
