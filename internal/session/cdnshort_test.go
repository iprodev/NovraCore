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
// answered at is given a second alone, or as long as it takes twice: none is begun beside it
// that would be let go. Any other connection is made as ever.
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
		is("one that is none, a moment after", false, "1", 600*time.Millisecond, 1)

		// The network closes that address: a second and a half later the others are tried, a
		// while apart, and as ever once it did not answer for five; and when the server answered
		// at another the next go there.
		delete(c.after, "203.0.113.1:443")
		second := is("a short one, the address closed", true, "2", 2100*time.Millisecond, 2)
		is("the next, nothing being known yet", true, "2", 2100*time.Millisecond, 3)
		second.answered()
		is("the next", true, "2", 600*time.Millisecond, 1)

		// One that fails there among many that do not says nothing. It is not first any more
		// once the server does not answer there and did not for a while; or at once, where the
		// CDN says that it does not pass on what comes for the name.
		isFirst := func(what, last string) {
			t.Helper()
			if list, _ := c.places.addresses(t.Context()); list[0].String() != "203.0.113."+last+":443" {
				t.Errorf("%s the first is %v", what, list[0])
			}
		}
		time.Sleep(goodFor - time.Second)
		second.failed(false)
		isFirst("one of many having failed,", "2")
		is("the next", true, "2", 600*time.Millisecond, 1)
		second.answered()
		time.Sleep(goodFor - time.Second)
		second.failed(false)
		isFirst("another having failed,", "2")
		time.Sleep(time.Second)
		second.failed(false)
		isFirst("none having been made for a while,", "1")
		second.answered()
		second.failed(true)
		isFirst("the CDN having refused the name,", "1")
	})
}

// Where the line stands still for a few seconds, no address answers: beside the one that did a
// moment before a few of the others are begun, not all of them, while that is a moment ago; and
// then all, as one after another where nothing is known.
func TestFewAreTriedWhileTheLineStandsStill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTries(t, "stands.test", 33)
		answers := func(after time.Duration) {
			for i := range 33 {
				c.after[fmt.Sprintf("203.0.113.%d:443", i+1)] = after
			}
		}
		for _, short := range []bool{true, false} {
			cdnGood.Clear()
			answers(300 * time.Millisecond)
			at, _, _, _ := c.reach(t, short)
			at.answered()
			answers(4300 * time.Millisecond)
			if _, took, n, err := c.reach(t, short); err != nil || took != 4300*time.Millisecond || n != 4 {
				t.Errorf("short %v: %d were begun in the %v that the line stood still, %v", short, n, took, err)
			}
			// It goes on: five seconds after the last answer they are begun as ever.
			answers(6300 * time.Millisecond)
			at.answered()
			if _, took, n, err := c.reach(t, short); err != nil || took != 6300*time.Millisecond || n < 10 || n > 12 {
				t.Errorf("short %v: %d were begun in %v, %v", short, n, took, err)
			}
			// And where the last answer was longer ago, at once.
			time.Sleep(goodFor)
			answers(900 * time.Millisecond)
			if _, _, n, _ := c.reach(t, false); n != 5 {
				t.Errorf("%d were begun a while after it answered", n)
			}
		}
	})
}

// On a slow line the address is given alone as long as it takes there, twice: how long that is
// as a rule is found from those that were made, and one that took longer alone says less.
func TestAnAddressIsGivenAsLongAsItTakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTries(t, "slow.test", 24)
		all := func(after time.Duration) {
			for i := range 24 {
				c.after[fmt.Sprintf("203.0.113.%d:443", i+1)] = after
			}
		}
		all(1300 * time.Millisecond)
		at, _, n, _ := c.reach(t, false)
		if at.answered(); n != 6 {
			t.Errorf("%d were begun for the first, nothing being known", n)
		}
		for range 5 {
			at, took, n, err := c.reach(t, true)
			if at.answered(); err != nil || n != 1 || took != 1300*time.Millisecond {
				t.Fatalf("%d were begun for one, which took %v, %v", n, took, err)
			}
		}
		// The line gets slower yet: some are begun beside for a while, and then none.
		all(3300 * time.Millisecond)
		beside := 0
		for range 8 {
			at, _, n, _ := c.reach(t, true)
			at.answered()
			beside = n - 1
		}
		if beside != 0 {
			t.Errorf("%d are begun beside one still", beside)
		}
		// However long it takes, not much longer than four seconds go by with one alone; and on a
		// quick line no less than one.
		all(6 * time.Second)
		for range 12 {
			at, _, _, _ := c.reach(t, true)
			at.answered()
		}
		delete(c.after, "203.0.113.1:443")
		if _, took, _, _ := c.reach(t, true); took != aloneMost+6*time.Second {
			t.Errorf("another is made after %v", took)
		}
		if g := (goodAt{takes: 50 * time.Millisecond}); g.alone() != aloneLeast {
			t.Errorf("one that takes %v is given %v", g.takes, g.alone())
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
