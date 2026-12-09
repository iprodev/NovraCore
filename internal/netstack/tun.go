// SPDX-License-Identifier: AGPL-3.0-or-later

package netstack

import (
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// TUN presents the stack as the device a WireGuard implementation reads its
// packets from and writes them to. Closing the device closes the stack.
func (s *Stack) TUN() tun.Device {
	events := make(chan tun.Event, 1)
	events <- tun.EventUp
	return &device{stack: s, events: events}
}

type device struct {
	stack  *Stack
	events chan tun.Event
	once   sync.Once
}

func (d *device) File() *os.File           { return nil }
func (d *device) MTU() (int, error)        { return d.stack.mtu, nil }
func (d *device) Name() (string, error)    { return "novra", nil }
func (d *device) Events() <-chan tun.Event { return d.events }
func (d *device) BatchSize() int           { return 1 }

func (d *device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.stack.ReadPacket(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func (d *device) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		d.stack.WritePacket(b[offset:])
	}
	return len(bufs), nil
}

func (d *device) Close() error {
	d.once.Do(func() { close(d.events) })
	return d.stack.Close()
}
