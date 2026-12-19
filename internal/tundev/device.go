// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build (linux && !android) || darwin || windows

package tundev

import (
	"errors"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// headroom is the room left before a packet for the header the device
// puts there.
const headroom = 16

// Device is a tunnel device of the system's, with the routing that sends
// the system's traffic into it.
type Device struct {
	cfg  Config
	tun  tun.Device
	name string

	// What was read from the device and not handed out yet: the device
	// gives several packets at a time.
	bufs  [][]byte
	sizes []int
	next  int
	count int

	writeMu sync.Mutex
	scratch [][]byte

	once     sync.Once
	closeErr error
	restore  []func()
}

// newDevice makes the Device for a device the system has opened.
func newDevice(cfg Config, dev tun.Device, name string) *Device {
	d := &Device{cfg: cfg, tun: dev, name: name}
	batch := dev.BatchSize()
	d.bufs, d.sizes = make([][]byte, batch), make([]int, batch)
	for i := range d.bufs {
		d.bufs[i] = make([]byte, headroom+max(cfg.MTU, 1500)+256)
	}
	d.scratch = [][]byte{make([]byte, headroom+65535)}
	return d
}

// Name returns the device's name.
func (d *Device) Name() string { return d.name }

// MTU returns the size of the largest packet.
func (d *Device) MTU() int { return d.cfg.MTU }

// ReadPacket returns the next packet the system sent into the device. It
// is called from one goroutine.
func (d *Device) ReadPacket(p []byte) (int, error) {
	for d.next >= d.count {
		n, err := d.tun.Read(d.bufs, d.sizes, headroom)
		if err != nil {
			if errors.Is(err, tun.ErrTooManySegments) {
				continue // what fitted was dropped with the rest
			}
			return 0, err
		}
		d.next, d.count = 0, n
	}
	size := min(d.sizes[d.next], len(d.bufs[d.next])-headroom)
	n := copy(p, d.bufs[d.next][headroom:headroom+size])
	d.next++
	return n, nil
}

// WritePacket hands the system a packet.
func (d *Device) WritePacket(p []byte) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	buf := d.scratch[0][:headroom+len(p)]
	copy(buf[headroom:], p)
	_, err := d.tun.Write([][]byte{buf}, headroom)
	return err
}

// Close takes the device away and puts the system's routing back.
func (d *Device) Close() error {
	d.once.Do(func() {
		for i := len(d.restore) - 1; i >= 0; i-- {
			d.restore[i]()
		}
		d.closeErr = d.tun.Close()
	})
	return d.closeErr
}
