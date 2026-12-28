// SPDX-License-Identifier: AGPL-3.0-or-later

package wire

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// A connection that is cut short ends at the far end as one that was reset, with what came
// before there to be read; and one closed as any, with nothing said of that.
func TestAbort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, abort := range []bool{true, false} {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		far, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		far.SetDeadline(time.Now().Add(5 * time.Second))
		part, all := &Meter{}, &Meter{}
		TCP(With(context.Background(), part), conn)
		all.Adopt(part)
		io.WriteString(conn, "a word")
		if _, err := io.ReadFull(far, make([]byte, 2)); err != nil {
			t.Fatal(err)
		}
		if abort {
			all.Abort()
		} else {
			all.Cut()
		}
		if _, err := conn.Write([]byte{1}); err == nil {
			t.Error("the connection is there still")
		}
		rest, err := io.ReadAll(far)
		if string(rest) != "word" && !abort || errors.Is(err, syscall.ECONNRESET) != abort {
			t.Errorf("cut short %v: %q came, and then %v", abort, rest, err)
		}
		far.Close()
	}
}
