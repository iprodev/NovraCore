// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy_test

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/decoy"
)

// What follows a decoy goes a round trip after it, for a filter that may see the
// one behind the other: 30 ms at the least, and half a second at the most. Where
// nothing at all comes back then, not so much as that the server has it, the wait
// for an answer ends within a second, or four round trips; where that much does, a
// server may take the time it was given; and one that answers is not cut short
// later. One that is closed meanwhile sends no more, and the server is told.
func TestWhatComesBackBehindADecoy(t *testing.T) {
	real := helloOf(t, carrier.FingerprintChrome, "hidden.example.test", decoy.NameWithin)
	var mu sync.Mutex
	type at struct {
		time.Time
		packet
	}
	for _, tc := range []struct {
		name  string
		trip  time.Duration
		pause time.Duration // between the decoy and what follows it
		// passes says whether the filter lets a packet of the client's with something
		// in it through; with nothing, all do.
		passes func(n int) bool
		answer time.Duration // after how long the server does; 0 for never
		ends   time.Duration // the wait, from when all of the message went; 0 for not at all
	}{
		{"nothing comes back", 100 * time.Millisecond, 100 * time.Millisecond, func(int) bool { return false }, 0, time.Second},
		{"nothing comes back, over a long way", 300 * time.Millisecond, 300 * time.Millisecond, func(int) bool { return false }, 0, 1200 * time.Millisecond},
		{"what follows is acknowledged", 10 * time.Millisecond, 30 * time.Millisecond, func(n int) bool { return n < 3 }, 0, 3 * time.Second},
		{"it answers late", 100 * time.Millisecond, 100 * time.Millisecond, func(int) bool { return true }, 1800 * time.Millisecond, 0},
		{"over a way longer than that", 700 * time.Millisecond, 500 * time.Millisecond, func(int) bool { return true }, 10 * time.Millisecond, 0},
	} {
		r := newRoad(t, 12, 5)
		r.takes(tc.trip / 2)
		var ln net.Listener
		var err error
		r.far.in(t, func() { ln, err = net.Listen("tcp4", farIP+":443") })
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			got := make([]byte, 0, 4096)
			for len(got) < len(real)+10 {
				b := make([]byte, 4096)
				n, err := c.Read(b)
				if err != nil {
					return
				}
				got = append(got, b[:n]...)
			}
			if tc.answer > 0 {
				time.Sleep(tc.answer)
				c.Write([]byte("an answer"))
			}
			io.Copy(io.Discard, c)
		}()
		var seen []at
		r.watch(func(p packet) bool {
			if !p.up || len(p.payload) == 0 {
				return true
			}
			mu.Lock()
			defer mu.Unlock()
			seen = append(seen, at{time.Now(), p})
			return tc.passes(len(seen))
		}, nil)
		var raw net.Conn
		r.near.in(t, func() { raw, err = net.Dial("tcp4", farIP+":443") })
		if err != nil {
			t.Fatal(err)
		}
		if got := decoy.Trip(raw.(*net.TCPConn)); got < tc.trip || got > tc.trip+50*time.Millisecond {
			t.Errorf("%s: a round trip is %v, and was taken to be %v", tc.name, tc.trip, got)
		}
		c := decoy.Client(raw.(*net.TCPConn), func(most int) ([]byte, error) { return carrier.HelloFor("seen.example.test", most) }, 10)
		c.Sent = func() { c.SetReadDeadline(time.Now().Add(3 * time.Second)) }
		if _, err := c.Write(real); err != nil || c.AsItIs() != nil {
			t.Fatalf("%s: %v, %v", tc.name, err, c.AsItIs())
		}
		went := time.Now()
		b := make([]byte, 100)
		n, err := c.Read(b)
		took := time.Since(went)
		if tc.ends == 0 && (err != nil || string(b[:n]) != "an answer") {
			t.Errorf("%s: %q, %v after %v", tc.name, b[:n], err, took)
		}
		if tc.ends > 0 && (!errors.Is(err, os.ErrDeadlineExceeded) || took < tc.ends-20*time.Millisecond || took > tc.ends+200*time.Millisecond) {
			t.Errorf("%s: %v after %v, want the end after %v", tc.name, err, took, tc.ends)
		}
		if tc.ends == 0 {
			// It is as any other from here on.
			c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			again := time.Now()
			if _, err := c.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(again) < 1400*time.Millisecond {
				t.Errorf("%s: later: %v after %v", tc.name, err, time.Since(again))
			}
		}
		if c.Arrived() {
			t.Errorf("%s: taken to have arrived", tc.name)
		}
		c.Close()
		mu.Lock()
		if between := seen[1].Sub(seen[0].Time); between < tc.pause-5*time.Millisecond || between > tc.pause+60*time.Millisecond {
			t.Errorf("%s: what follows the decoy went %v after it, and not %v", tc.name, between, tc.pause)
		}
		if seen[1].payload[0] != 0x16 {
			t.Errorf("%s: what follows the decoy begins with %x", tc.name, seen[1].payload[:5])
		}
		mu.Unlock()
		ln.Close()
		t.Logf("%s: %v, %v after it all went", tc.name, err, took.Round(time.Millisecond))
	}

	// Cut by the filter for what it read in the decoy, it waits no longer to go on.
	cut := newRoad(t, 12, 5)
	cut.takes(200 * time.Millisecond)
	var stops net.Listener
	var err error
	cut.far.in(t, func() { stops, err = net.Listen("tcp4", farIP+":443") })
	if err != nil {
		t.Fatal(err)
	}
	defer stops.Close()
	there := make(chan net.Conn, 1)
	go func() {
		if c, err := stops.Accept(); err == nil {
			there <- c
		}
	}()
	var broken net.Conn
	cut.near.in(t, func() { broken, err = net.Dial("tcp4", farIP+":443") })
	if err != nil {
		t.Fatal(err)
	}
	accepted := <-there
	cut.takes(0) // the filter is nearer
	cut.watch(func(p packet) bool {
		if p.up && len(p.payload) > 0 {
			accepted.(*net.TCPConn).SetLinger(0)
			accepted.Close()
			return false
		}
		return true
	}, nil)
	d := decoy.Client(broken.(*net.TCPConn), func(most int) ([]byte, error) { return carrier.HelloFor("seen.example.test", most) }, 10)
	since := time.Now()
	if _, err := d.Write(real); !errors.Is(err, unix.ECONNRESET) && !errors.Is(err, unix.EPIPE) || time.Since(since) > 100*time.Millisecond {
		t.Errorf("one that is cut goes on after %v: %v", time.Since(since), err)
	}
	if d.Close(); d.Arrived() {
		t.Error("one that is cut is taken to have arrived")
	}

	// Closed while it waits to go on: nothing of the message goes any more, and it
	// takes no longer; the server has the end of it.
	r := newRoad(t, 12, 5)
	r.takes(200 * time.Millisecond)
	var seen []at
	ended := make(chan error, 1)
	var ln net.Listener
	r.far.in(t, func() { ln, err = net.Listen("tcp4", farIP+":443") })
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = c.Read(make([]byte, 10))
		ended <- err
		c.Close()
	}()
	r.watch(func(p packet) bool {
		if p.up && len(p.payload) > 0 {
			mu.Lock()
			defer mu.Unlock()
			seen = append(seen, at{time.Now(), p})
		}
		return true
	}, nil)
	var raw net.Conn
	r.near.in(t, func() { raw, err = net.Dial("tcp4", farIP+":443") })
	if err != nil {
		t.Fatal(err)
	}
	c := decoy.Client(raw.(*net.TCPConn), func(most int) ([]byte, error) { return carrier.HelloFor("seen.example.test", most) }, 10)
	wrote := make(chan error, 1)
	go func() { _, err := c.Write(real); wrote <- err }()
	time.Sleep(150 * time.Millisecond)
	began := time.Now()
	c.Close()
	if took := time.Since(began); took > 50*time.Millisecond {
		t.Errorf("closing it took %v", took)
	}
	if err := <-wrote; !errors.Is(err, net.ErrClosed) {
		t.Errorf("the message went on: %v", err)
	}
	if err := <-ended; !errors.Is(err, unix.ECONNRESET) {
		t.Errorf("the server has it end with %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || slices.ContainsFunc(seen, func(p at) bool { return bytes.Contains(p.payload, []byte("hidden")) }) {
		t.Errorf("%d packets went", len(seen))
	}
}
