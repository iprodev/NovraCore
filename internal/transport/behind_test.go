// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

// backed is a stream through a tunnel that is told what waits behind what it is given.
type backed struct {
	net.Conn
	behind  Behind
	dropped bool
}

func (b *backed) BackedBy(behind Behind, dropped bool) { b.behind, b.dropped = behind, dropped }

// wrapped is a connection that wraps another, as what counts its bytes does.
type wrapped struct{ net.Conn }

func (w wrapped) NetConn() net.Conn { return w.Conn }

// A stream through a tunnel is told what waits on the application's socket behind what it is
// given to write, and that the application closed it: of what is between the two nothing hides
// that. And whether what is left is of any use hangs on the port.
func TestWhatWaitsBehind(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("told of a socket on Linux alone")
	}
	for _, tc := range []struct {
		port    uint16
		dropped bool
	}{{443, true}, {80, true}, {5222, true}, {22, false}, {25, false}} {
		app, a := tcpPair(t)
		to, far := net.Pipe()
		b := &backed{Conn: to}
		done := make(chan error, 1)
		go func() { done <- JoinApp(context.Background(), wrapped{a}, wrapped{b}, tc.port) }()
		app.Write(make([]byte, 1000))
		io.ReadFull(far, make([]byte, 1)) // Join holds the other 999
		if b.behind == nil || b.dropped != tc.dropped {
			t.Fatalf("port %d: told %v, dropped %v", tc.port, b.behind != nil, b.dropped)
		}
		waits := func(want int, closed bool) {
			t.Helper()
			n, over := b.behind()
			for deadline := time.Now().Add(5 * time.Second); (n != want || over != closed) && time.Now().Before(deadline); n, over = b.behind() {
				time.Sleep(time.Millisecond)
			}
			if n != want || over != closed {
				t.Errorf("port %d: %d bytes wait, over %v; want %d, %v", tc.port, n, over, want, closed)
			}
		}
		waits(0, false)
		app.Write(make([]byte, 5000))
		waits(5000, false)
		app.Close()
		waits(5000, true)
		far.Close()
		<-done
		if n, _ := b.behind(); n != 0 {
			t.Errorf("port %d: %d bytes wait on a socket that is closed", tc.port, n)
		}
	}
}
