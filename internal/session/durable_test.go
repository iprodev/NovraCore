// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// pairOn attaches a and b to the two ends of a new pipe, from what each
// has received, as a client and a server do after hello and welcome.
func pairOn(t *testing.T, a, b *durable) (net.Conn, net.Conn) {
	t.Helper()
	x, y, err := pair(a, b)
	if err != nil {
		t.Fatal(err)
	}
	return x, y
}

func pair(a, b *durable) (net.Conn, net.Conn, error) {
	ra, err := a.prepare()
	if err != nil {
		return nil, nil, err
	}
	rb, err := b.prepare()
	if err != nil {
		return nil, nil, err
	}
	x, y := net.Pipe()
	if _, err := a.attach(x, rb); err != nil {
		return nil, nil, err
	}
	if _, err := b.attach(y, ra); err != nil {
		return nil, nil, err
	}
	return x, y, nil
}

func quick() durableConfig {
	return durableConfig{window: 256 << 10, ackStep: 16 << 10, ackDelay: 5 * time.Millisecond,
		pingEvery: 50 * time.Millisecond, deadAfter: 500 * time.Millisecond, linger: 5 * time.Second}
}

// What is written reaches the other end in order and once, both ways at
// once, while the way under it is cut and made anew again and again.
func TestDurableCarriesAcrossWays(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	defer a.Close()
	defer b.Close()
	pairOn(t, a, b)

	const size = 6 << 20
	send := func(d *durable, data []byte, errs chan<- error) {
		for len(data) > 0 {
			n := min(len(data), 7000)
			if _, err := d.Write(data[:n]); err != nil {
				errs <- err
				return
			}
			data = data[n:]
		}
		errs <- nil
	}
	receive := func(d *durable, want []byte, errs chan<- error) {
		got := make([]byte, len(want))
		_, err := io.ReadFull(d, got)
		if err == nil && !bytes.Equal(got, want) {
			err = errors.New("the bytes that arrived are not the ones written")
		}
		errs <- err
	}
	ab, ba := make([]byte, size), make([]byte, size)
	rand.Read(ab)
	rand.Read(ba)
	errs := make(chan error, 5)
	go send(a, ab, errs)
	go send(b, ba, errs)
	go receive(b, ab, errs)
	go receive(a, ba, errs)

	stop := make(chan struct{})
	var cuts sync.WaitGroup
	cuts.Add(1)
	n := 0
	go func() {
		defer cuts.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(15 * time.Millisecond):
			}
			if _, _, err := pair(a, b); err != nil {
				errs <- err
				return
			}
			n++
		}
	}()
	for range 4 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	cuts.Wait()
	if n < 5 {
		t.Errorf("the way was cut only %d times", n)
	}
	t.Logf("%d MB each way over %d ways", size>>20, n+1)
}

// A way that dies under the session is noticed, and the session waits
// for the next for as long as it lingers, then ends.
func TestDurableWaitsThenEnds(t *testing.T) {
	cfg := quick()
	cfg.linger = 300 * time.Millisecond
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer b.Close()
	lost := make(chan struct{}, 1)
	a.setOnLost(func() { lost <- struct{}{} })
	x, _ := pairOn(t, a, b)
	x.Close()
	select {
	case <-lost:
	case <-time.After(2 * time.Second):
		t.Fatal("the lost way was not noticed")
	}
	start := time.Now()
	_, err := a.Read(make([]byte, 1))
	if !errors.Is(err, errLingered) {
		t.Fatalf("read after the wait: %v", err)
	}
	if waited := time.Since(start); waited < 200*time.Millisecond {
		t.Errorf("ended after %v, before its wait was over", waited)
	}
}

// A way on which nothing is heard is given up, even if it never says so.
func TestDurableGivesUpASilentWay(t *testing.T) {
	a := newDurable(quick(), nil)
	defer a.Close()
	lost := make(chan struct{}, 1)
	a.setOnLost(func() { lost <- struct{}{} })
	x, y := net.Pipe()
	defer y.Close()
	go io.Copy(io.Discard, y) // takes everything, answers nothing
	if _, err := a.attach(x, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-lost:
	case <-time.After(3 * time.Second):
		t.Fatal("a silent way was kept")
	}
}

// One end closing tells the other, which reads to the end.
func TestDurableClose(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	defer b.Close()
	pairOn(t, a, b)
	if _, err := a.Write([]byte("last words")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	a.Close()
	got, err := io.ReadAll(b)
	if err != nil || string(got) != "last words" {
		t.Fatalf("read %q, %v", got, err)
	}
}

// The window holds a writer back while the far end does not read.
func TestDurableWindow(t *testing.T) {
	cfg := quick()
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer a.Close()
	defer b.Close()
	pairOn(t, a, b)
	wrote := make(chan int, 1)
	go func() {
		n := 0
		chunk := make([]byte, 32<<10)
		for n < 4*cfg.window {
			if _, err := a.Write(chunk); err != nil {
				break
			}
			n += len(chunk)
		}
		wrote <- n
	}()
	select {
	case n := <-wrote:
		t.Fatalf("wrote %d bytes with a window of %d and no reader", n, cfg.window)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := io.CopyN(io.Discard, b, int64(4*cfg.window)); err != nil {
		t.Fatal(err)
	}
	<-wrote
}

// An end that says it had more than was sent, or less than it read, is
// not taken.
func TestDurableMismatch(t *testing.T) {
	a := newDurable(quick(), nil)
	defer a.Close()
	x, y := net.Pipe()
	defer y.Close()
	if _, err := a.attach(x, 10); !errors.Is(err, errMismatch) {
		t.Fatalf("attached with 10 bytes had of none sent: %v", err)
	}
}
