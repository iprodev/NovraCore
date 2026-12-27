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

// A device hands over all the packets that are waiting in it, as many as there is
// room for, and waits only when there is none.
func TestReadPackets(t *testing.T) {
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
	defer dev.Close()
	if dev.LargestPacket() <= dev.MTU() {
		t.Errorf("the largest packet it takes is of %d bytes", dev.LargestPacket())
	}
	send := func(sizes ...int) {
		for _, size := range sizes {
			if _, err := unix.Write(system, bytes.Repeat([]byte{byte(size)}, size)); err != nil {
				t.Error(err)
			}
		}
	}
	bufs := make([][]byte, 4)
	for i := range bufs {
		bufs[i] = make([]byte, 1400)
	}
	expect := func(sizes ...int) {
		t.Helper()
		n, err := dev.ReadPackets(bufs)
		if err != nil || n != len(sizes) {
			t.Fatalf("%d packets, want %d: %v", n, len(sizes), err)
		}
		for i, size := range sizes {
			if !bytes.Equal(bufs[i], bytes.Repeat([]byte{byte(size)}, size)) {
				t.Errorf("packet %d is of %d bytes, want %d", i, len(bufs[i]), size)
			}
		}
	}
	send(1400, 20, 600, 7, 1400, 21)
	expect(1400, 20, 600, 7)
	expect(1400, 21) // each has room for the MTU again
	go func() {
		time.Sleep(50 * time.Millisecond)
		send(40)
	}()
	expect(40)

	read := make(chan error, 1)
	go func() {
		_, err := dev.ReadPackets(bufs)
		read <- err
	}()
	time.Sleep(50 * time.Millisecond)
	dev.Close()
	select {
	case err := <-read:
		if err == nil {
			t.Error("packets were read from a closed device")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the device did not end the read that was waiting")
	}
	if _, err := dev.ReadPackets(bufs); err == nil {
		t.Error("packets were read from a closed device")
	}
}
