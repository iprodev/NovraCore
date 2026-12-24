// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/testpeer"
)

// carry brings n bytes through the proxy, and takes as many.
func carry(t *testing.T, proxy string, n int) {
	t.Helper()
	conn, code := throughProxy(t, proxy, "echo.test:80")
	if conn == nil {
		t.Fatalf("the proxy refused with %d", code)
	}
	defer conn.Close()
	go conn.Write(bytes.Repeat([]byte{1}, n))
	if _, err := io.ReadFull(conn, make([]byte, n)); err != nil {
		t.Fatal(err)
	}
}

// lose has the connections over the exit in use, of name, cut, and returns how
// long it took to connect again once the engine found it lost, and what was
// built for that.
func lose(t *testing.T, e *Engine, w *testpeer.Exits, name string) (took time.Duration, built string) {
	t.Helper()
	sub := e.Subscribe()
	defer sub.Cancel()
	w.Builds()
	w.Cut(name)
	var lost time.Time
	for end := time.After(30 * time.Second); ; {
		select {
		case u := <-sub.C:
			switch {
			case u.Status == nil:
			case u.Status.State == StateReconnecting && lost.IsZero():
				lost = time.Now()
			case u.Status.State == StateConnected && !lost.IsZero():
				return time.Since(lost), w.Builds()
			}
		case <-end:
			t.Fatalf("not lost and connected again within 30 s: %+v", e.Status())
		}
	}
}

// Where one way of a profile works, and is stopped now and then, it is tried
// first each time it was lost, having brought over a megabyte: none of the
// others, which do not answer, has its head start before it.
func TestAWayThatCarriedIsTriedFirstAgain(t *testing.T) {
	w := testpeer.NewExits()
	e := running(t, w, nil)
	e.probeTimeout = 2 * time.Second
	for _, name := range []string{"a", "c", "d"} {
		w.Silence(name, true)
	}
	if err := e.Connect(context.Background(), profileOf("a", "b", "c", "d"), settingsFor(), ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	for range 2 {
		carry(t, s.SOCKS5, 1_200_000)
		took, built := lose(t, e, w, "b")
		t.Logf("connected again after %v, having tried %q", took.Round(time.Millisecond), built)
		if took > 3*time.Second || built != "b" {
			t.Errorf("connected again after %v, having tried %q", took.Round(time.Millisecond), built)
		}
	}
}

// So is one that carried little, but lasted.
func TestAWayThatLastedIsTriedFirstAgain(t *testing.T) {
	setKnobs(func() { wellLived = 500 * time.Millisecond })
	t.Cleanup(func() { setKnobs(func() { wellLived = 30 * time.Second }) })
	w := testpeer.NewExits()
	e := running(t, w, nil)
	for _, name := range []string{"a", "c"} {
		w.Silence(name, true)
	}
	if err := e.Connect(context.Background(), profileOf("a", "b", "c"), settingsFor(), ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	for range 3 {
		time.Sleep(700 * time.Millisecond)
		if took, built := lose(t, e, w, "b"); built != "b" {
			t.Errorf("connected again after %v, having tried %q", took.Round(time.Millisecond), built)
		}
	}
}

// One that did well is not given up where it does not connect at once, as where
// the network comes back a little after the connection was lost: it has another
// turn after the others, in the same round. And where no other connected
// either, that says nothing of it: it is the first of the next round too.
func TestAWayThatDidWellHasAnotherTurn(t *testing.T) {
	w := testpeer.NewExits()
	e := running(t, w, nil)
	e.probeTimeout, e.raceAfter = 3*time.Second, 200*time.Millisecond
	for _, name := range []string{"a", "c", "d"} {
		w.Silence(name, true)
	}
	if err := e.Connect(context.Background(), profileOf("a", "b", "c", "d"), settingsFor(), ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	for _, c := range []struct {
		gone, within time.Duration
		turns        int
	}{
		{300 * time.Millisecond, 1500 * time.Millisecond, 2},
		{2 * time.Second, 5 * time.Second, 3},
	} {
		carry(t, s.SOCKS5, 1_200_000)
		w.Break("b", true)
		back := time.AfterFunc(time.Hour, func() { w.Break("b", false) })
		sub := e.Subscribe()
		go func() {
			defer sub.Cancel()
			for u := range sub.C {
				if u.Status != nil && u.Status.State == StateReconnecting {
					back.Reset(c.gone)
					return
				}
			}
		}()
		took, built := lose(t, e, w, "b")
		t.Logf("the network away for %v more: connected again after %v, having tried %q", c.gone, took.Round(time.Millisecond), built)
		if took > c.within || strings.Count(built, "b") != c.turns || !strings.HasPrefix(built, "b") || !strings.HasSuffix(built, "b") {
			t.Errorf("the network away for %v more: connected again after %v, having tried %q", c.gone, took.Round(time.Millisecond), built)
		}
	}
}

// One that stopped having carried less than 64 KB, soon after it connected, is
// tried after the others, which work: also where it did well before.
func TestAWayThatStoppedSoonIsTriedLast(t *testing.T) {
	w := testpeer.NewExits()
	e := running(t, w, nil)
	if err := e.Connect(context.Background(), profileOf("a", "b", "c"), settingsFor(), ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	carry(t, s.SOCKS5, 1_200_000)
	if _, built := lose(t, e, w, "a"); built != "a" {
		t.Fatalf("having carried 1.2 MB: tried %q", built)
	}
	carry(t, s.SOCKS5, 50_000)
	if _, built := lose(t, e, w, "a"); built != "b" {
		t.Errorf("having carried 50 KB: tried %q, not another first", built)
	}
	// And after the third too: it is the last of them.
	carry(t, s.SOCKS5, 50_000)
	if _, built := lose(t, e, w, "b"); built != "c" {
		t.Errorf("having carried 50 KB: tried %q, not the third first", built)
	}
}

// Of ways that did well lately the one that lasted longest goes first; one that
// did not connect since, or did well too long ago, counts no more; and nothing
// does while the last connection was not lost.
func TestWhichDidWell(t *testing.T) {
	st, chains, now := &steady{}, profileOf("a", "b", "c", "d").Chains, time.Now()
	all := []int{0, 1, 2, 3}
	is := func(want ...int) {
		t.Helper()
		if got := st.thoseThatDidWell("net", chains, all, now); !slices.Equal(got, want) {
			t.Errorf("%v, not %v", got, want)
		}
	}
	is()
	st.didWell("net", chains[1], stood{lived: 49 * time.Second, carried: 5_700_000, at: now})
	is()
	st.lostLast("net", true)
	is(1)
	st.didWell("net", chains[3], stood{lived: 10 * time.Minute, carried: 12_800_000, at: now.Add(-20 * time.Minute)})
	st.didWell("net", chains[0], stood{lived: time.Hour, carried: 1 << 30, at: now.Add(-lastFor)})
	st.didWell("net", chains[2], stood{lived: 49 * time.Second, carried: 1_000_000, at: now})
	is(3, 1, 2)
	st.notWell("net", chains[3])
	is(1, 2)
	if got := st.thoseThatDidWell("another", chains, all, now); got != nil {
		t.Errorf("on another network: %v", got)
	}
	st.lostLast("net", false)
	is()
	for _, s := range []stood{{lived: 31 * time.Second}, {carried: 1_100_000}} {
		if !s.well() {
			t.Errorf("%+v is not said to have done well", s)
		}
	}
	if s := (stood{lived: 20 * time.Second, carried: 60 << 10}); s.well() {
		t.Errorf("%+v is said to have done well", s)
	}
}
