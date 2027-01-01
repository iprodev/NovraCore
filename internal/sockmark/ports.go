// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
)

// The device's own ports, for many short connections one after another, and for a tunnel over
// UDP that leaves each for the next. The system gives a port out again as soon as nothing keeps
// it, and a connection that was ended with one packet (wire.Meter.Abort) leaves nothing that
// does, nor does a socket over UDP that was closed: the next to the same address may go out from
// it seconds later. A network that counts what goes on a connection may count on from where the
// one before was then, and stop the new one at once.
const (
	portsFrom = 32768 // and those before are other programs' to listen on
	portsTill = 61000
	// Not all of them follow each other: each is up to portStep after the last.
	portStep = 3
	// portTries is how many are tried that something else has, before it is left to the system.
	portTries = 8
)

// lastPort is the last that was given out, from portsFrom on.
var lastPort atomic.Uint32

func init() { lastPort.Store(rand.Uint32N(portsTill - portsFrom)) }

// nextPort is a port that none of these connections had for thousands of others.
func nextPort() int {
	from := uint32(portsFrom)
	if runtime.GOOS != "linux" {
		from = 49152 // these others give out by themselves
	}
	return int(from + lastPort.Add(1+rand.Uint32N(portStep))%(portsTill-from))
}

type inTurn struct{}

// InTurn is ctx for making connections over TCP in, or sockets over UDP (DialUDP), that go out
// each from another port of the device's, none of which was used for a while.
func InTurn(ctx context.Context) context.Context { return context.WithValue(ctx, inTurn{}, true) }

// Dial makes a connection over TCP by dial, which has a dialer whose sockets are as Dialer's:
// from the next port in its turn, where ctx is InTurn's.
func Dial(ctx context.Context, dial func(*net.Dialer) (net.Conn, error)) (net.Conn, error) {
	return dialInTurn(ctx, func(port int) net.Addr { return &net.TCPAddr{Port: port} }, dial)
}

// DialOverUDP is Dial for a socket over UDP.
func DialOverUDP(ctx context.Context, dial func(*net.Dialer) (net.Conn, error)) (net.Conn, error) {
	return dialInTurn(ctx, func(port int) net.Addr { return &net.UDPAddr{Port: port} }, dial)
}

func dialInTurn(ctx context.Context, from func(port int) net.Addr, dial func(*net.Dialer) (net.Conn, error)) (net.Conn, error) {
	if yes, _ := ctx.Value(inTurn{}).(bool); yes {
		for range portTries {
			d := Dialer()
			d.LocalAddr = from(nextPort())
			conn, err := dial(d)
			if err == nil || !taken(err) || ctx.Err() != nil {
				return conn, err
			}
		}
	}
	return dial(Dialer())
}

// taken reports whether err is that a port could not be had: something else has it, or it is
// kept from programs, or a connection from it to the same place is there still.
func taken(err error) bool {
	if call := (*os.SyscallError)(nil); errors.As(err, &call) && call.Syscall == "bind" {
		return true
	}
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EADDRNOTAVAIL)
}
