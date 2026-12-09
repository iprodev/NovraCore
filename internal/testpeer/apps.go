// SPDX-License-Identifier: AGPL-3.0-or-later

package testpeer

import (
	"net/netip"

	"github.com/iprodev/novracore/internal/netstack"
)

// Apps stands in for the applications of a device whose traffic goes into
// a tunnel device: a host with an address of its own and a route to
// everywhere through the device. What is dialled from it comes out of the
// device as IP packets, as from a system's TUN device.
type Apps struct {
	*netstack.Stack
}

// NewApps returns applications behind a tunnel device, whose resolver, if
// given, is where they look names up.
func NewApps(resolvers ...netip.Addr) (*Apps, error) {
	stack, err := netstack.New([]netip.Addr{netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("fd00:9::2")}, resolvers, 1400)
	if err != nil {
		return nil, err
	}
	return &Apps{Stack: stack}, nil
}

// Device returns the tunnel device the applications send into.
func (a *Apps) Device() *AppsDevice { return &AppsDevice{apps: a} }

// AppsDevice is the device end of Apps.
type AppsDevice struct{ apps *Apps }

// ReadPacket returns the next packet an application sent.
func (d *AppsDevice) ReadPacket(p []byte) (int, error) { return d.apps.ReadPacket(p) }

// WritePacket hands a packet to the application it is for.
func (d *AppsDevice) WritePacket(p []byte) error {
	d.apps.WritePacket(p)
	return nil
}

// MTU returns the size of the largest packet.
func (d *AppsDevice) MTU() int { return d.apps.MTU() }

// Close closes the device, and the applications with it.
func (d *AppsDevice) Close() error { return d.apps.Close() }
