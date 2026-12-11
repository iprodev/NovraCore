// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"crypto/rand"
	"sync"

	"github.com/iprodev/novracore/internal/noise"
)

// A client names the device it runs on in its handshakes, so that a
// server that lets a user have a number of devices at once can count
// them. The name is random, kept by whoever runs the client (the engine
// keeps one per store), and the same for every server: it says nothing of
// the device but that it is the same one.

var (
	deviceMu sync.Mutex
	device   []byte
)

// SetDevice sets the name of the device this process runs on
// (noise.DeviceSize bytes); nil makes one at random for this process.
func SetDevice(name []byte) {
	deviceMu.Lock()
	defer deviceMu.Unlock()
	if len(name) == noise.DeviceSize {
		device = append([]byte(nil), name...)
		return
	}
	device = nil
}

// deviceName is the device's name, made at random for the process the
// first time if none was set.
func deviceName() []byte {
	deviceMu.Lock()
	defer deviceMu.Unlock()
	if device == nil {
		device = make([]byte, noise.DeviceSize)
		rand.Read(device)
	}
	return device
}
