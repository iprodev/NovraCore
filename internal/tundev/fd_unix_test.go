// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package tundev

import (
	"bytes"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A device handed over as a descriptor: packets go both ways one at a
// time, and Close ends a read that is waiting. A pair of datagram sockets
// stands in for the device, each datagram a packet.
func TestFromFD(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	system := pair[1]
	defer unix.Close(system)
	dev, err := FromFD(pair[0], 1400, "handed0")
	if err != nil {
		t.Fatal(err)
	}
	if dev.Name() != "handed0" || dev.MTU() != 1400 {
		t.Errorf("the device is %s with packets of %d", dev.Name(), dev.MTU())
	}

	for _, packet := range [][]byte{{0x45, 1, 2, 3}, bytes.Repeat([]byte{0x60}, 1400)} {
		if _, err := unix.Write(system, packet); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		n, err := dev.ReadPacket(buf)
		if err != nil || !bytes.Equal(buf[:n], packet) {
			t.Fatalf("a packet of %d bytes was read as %d: %v", len(packet), n, err)
		}
		if err := dev.WritePacket(packet); err != nil {
			t.Fatal(err)
		}
		if n, err = unix.Read(system, buf); err != nil || !bytes.Equal(buf[:n], packet) {
			t.Fatalf("a packet of %d bytes was written as %d: %v", len(packet), n, err)
		}
	}

	read := make(chan error, 1)
	go func() {
		_, err := dev.ReadPacket(make([]byte, 1500))
		read <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if err == nil {
			t.Error("a packet was read from a closed device")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the device did not end the read that was waiting")
	}
	if _, err := FromFD(-1, 1400, "none"); err == nil {
		t.Error("a device was made of no descriptor")
	}
}
