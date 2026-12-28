// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// tries is a CDN of many addresses, each of which answers after a while of its own, or not at
// all.
type tries struct {
	places cdnPlaces
	after  map[string]time.Duration // by the address; one that is not in it never answers

	mu    sync.Mutex
	begun []string
}

func newTries(t *testing.T, host string, n int) *tries {
	c := &tries{places: cdnPlaces{host: host}, after: map[string]time.Duration{}}
	for i := range n {
		c.places.list = append(c.places.list, mustAddr(t, fmt.Sprintf("203.0.113.%d:443", i+1)))
	}
	t.Cleanup(func() { cdnGood.Clear(); cdnNot.Clear() })
	return c
}

// reach has a connection made, a short one it may be, and says to which address, how soon,
// and to how many one was begun.
func (c *tries) reach(t *testing.T, short bool) (at cdnAt, took time.Duration, begun int, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if short {
		ctx = asShort(ctx, &shortDial{})
	}
	c.begun = nil
	since := time.Now()
	_, at, err = reachCDN(ctx, c.places, slog.New(slog.DiscardHandler), func(ctx context.Context, at transport.Address) (string, error) {
		c.mu.Lock()
		c.begun = append(c.begun, at.String())
		after, answers := c.after[at.String()]
		c.mu.Unlock()
		if !answers {
			<-ctx.Done()
			return "", ctx.Err()
		}
		select {
		case <-time.After(after):
			return at.String(), nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}, func(string) {})
	took = time.Since(since)
	synctest.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	return at, took, len(c.begun), err
}

// Where many short connections are made one after another, the address that the server last
// answered at is given a second alone: none is begun beside it that would be let go. Any
// other connection is made as ever.
func TestShortConnectionsGoToTheAddressThatAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTries(t, "shorts.test", 24) // begun a quarter of a second apart
		for i := range 24 {
			c.after[fmt.Sprintf("203.0.113.%d:443", i+1)] = 600 * time.Millisecond
		}
		is := func(what string, short bool, last string, took time.Duration, begun int) cdnAt {
			t.Helper()
			at, after, n, err := c.reach(t, short)
			if err != nil || at.at.String() != "203.0.113."+last+":443" || after != took || n != begun {
				t.Errorf("%s: %v after %v, one begun to each of %d, %v", what, at.at, after, n, err)
			}
			return at
		}
		first := is("the first", false, "1", 600*time.Millisecond, 3)
		is("a short one, the server having answered at none yet", true, "1", 600*time.Millisecond, 3)
		first.answered()
		is("a short one", true, "1", 600*time.Millisecond, 1)
		is("one that is none", false, "1", 600*time.Millisecond, 3)

		// The network closes that address: a second later the others are tried as ever, and once
		// the server answered at another the next go there.
		delete(c.after, "203.0.113.1:443")
		second := is("a short one, the address closed", true, "2", 1600*time.Millisecond, 4)
		is("the next, nothing being known yet", true, "2", 1600*time.Millisecond, 4)
		second.answered()
		is("the next", true, "2", 600*time.Millisecond, 1)

		// It is not first any more once the server does not answer there.
		second.failed(false)
		if list, _ := c.places.addresses(t.Context()); list[0].String() != "203.0.113.1:443" {
			t.Errorf("the first is %v still", list[0])
		}
	})
}

// An address that says that it does not pass on what comes for the name goes behind the
// others for a while; until the server answers there after all.
func TestAnAddressThatRefusesTheName(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTries(t, "refuses.test", 3)
		for i := range 3 {
			c.after[fmt.Sprintf("203.0.113.%d:443", i+1)] = 100 * time.Millisecond
		}
		order := func(what string, want ...string) {
			t.Helper()
			list, _ := c.places.addresses(t.Context())
			var got []string
			for _, a := range list {
				got = append(got, a.Host()[len("203.0.113."):])
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: %q", what, got)
			}
		}
		order("at first", "1", "2", "3")
		at, _, _, _ := c.reach(t, false)
		at.failed(true)
		order("one that refused", "2", "3", "1")
		if at, _, _, err := c.reach(t, false); err != nil || at.at.String() != "203.0.113.2:443" {
			t.Errorf("the next goes to %v, %v", at.at, err)
		}
		time.Sleep(cdnNotFor)
		order("a while later", "1", "2", "3")
		at.failed(true)
		at.answered()
		order("the server having answered there", "1", "2", "3")
	})
	for err, refuses := range map[error]bool{
		&statusError{403, errors.New("Forbidden")}:                        true,
		fmt.Errorf("a way: %w", &statusError{403, errors.New("no")}):      true,
		fmt.Errorf("a way: %w", &statusError{502, errors.New("no host")}): false,
		errors.New("403"): false,
	} {
		if refusesName(err) != refuses {
			t.Errorf("%v refuses the name: %v", err, !refuses)
		}
	}
}
