// SPDX-License-Identifier: AGPL-3.0-or-later

package logsum

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// lines is a log, and a function that returns its lines so far without their times.
func lines(level slog.Level) (*slog.Logger, func() []string) {
	buf := &lockedBuffer{}
	log := slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: level, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}}))
	return log, func() []string {
		if buf.String() == "" {
			return nil
		}
		return strings.Split(strings.TrimSpace(buf.String()), "\n")
	}
}

func want(t *testing.T, got func() []string, want ...string) {
	t.Helper()
	if g := got(); fmt.Sprint(g) != fmt.Sprint(want) {
		t.Errorf("the log says:\n%s\nwant:\n%s", strings.Join(g, "\n"), strings.Join(want, "\n"))
	}
}

// TestGathered: of nine lines that say the same of an address each there is one, with how many
// it was, once the group is over or the while is; those of another kind, or group, apart.
func TestGathered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, got := lines(slog.LevelInfo)
		g := NewGatherer(log, slog.LevelInfo, "no answer came", "addresses", 10*time.Second)
		for i := range 9 {
			g.Add("one", "a", fmt.Sprint("address", i), "beginning", "a")
			g.Add("one", "b", "address0", "beginning", "b")
			g.Add("other", "a", "address0", "beginning", "a", "way", "other")
		}
		want(t, got)
		g.Say("one")
		first := []string{`level=INFO msg="no answer came" beginning=a addresses=9`, `level=INFO msg="no answer came" beginning=b addresses=1`}
		want(t, got, first...)
		g.Say("one") // it was said
		want(t, got, first...)
		time.Sleep(11 * time.Second)
		all := append(first, `level=INFO msg="no answer came" beginning=a way=other addresses=1`)
		want(t, got, all...)
		g.Add("one", "a", "address0", "beginning", "a")
		if !g.Drop("one") || g.Drop("one") {
			t.Error("what there was is not dropped, or is twice")
		}
		time.Sleep(11 * time.Second)
		want(t, got, all...)
	})
}

// TestUnmet: what is asked for while there is no connection is one line every ten seconds.
func TestUnmet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, got := lines(slog.LevelDebug)
		off := true
		u := NewUnmet(func() bool { return off }, log, slog.LevelDebug, "asked for, and not connected", 10*time.Second)
		for i := range 20 {
			u.Name(fmt.Sprintf("host%d.test", i%4))
			u.Destination(fmt.Sprintf("192.0.2.%d:443", i%3), "443")
			if i%5 == 0 {
				u.Destination("192.0.2.9:443", "443 over UDP")
			}
		}
		want(t, got)
		time.Sleep(11 * time.Second)
		first := `level=DEBUG msg="asked for, and not connected" names=4 destinations=4 ports="443 (20), 443 over UDP (4)" within=10s`
		want(t, got, first)
		time.Sleep(time.Minute)
		want(t, got, first)
		for i := range 40 {
			for range 40 - i {
				u.Destination("host.test", fmt.Sprint(1000+i))
			}
		}
		u.Say()
		u.Say()
		if l := got(); len(l) != 2 || !strings.Contains(l[1], `names=0 destinations=1 ports="1000 (40), 1001 (39), `) || !strings.Contains(l[1], `1011 (29), others (406)"`) {
			t.Errorf("of many ports:\n%s", strings.Join(l, "\n"))
		}
		if !u.Name("host.test") || (*Unmet)(nil).Name("host.test") || (*Unmet)(nil).Destination("host.test", "443") {
			t.Error("whether it is noted is not said")
		}
		if off = false; u.Name("host.test") || u.Destination("host.test", "443") {
			t.Error("noted while there is a connection")
		}
	})
	log, got := lines(slog.LevelInfo)
	u := NewUnmet(func() bool { return true }, log, slog.LevelDebug, "x", time.Hour)
	if !u.Name("host.test") || u.timer != nil || got() != nil {
		t.Error("something is kept at a level that is not logged")
	}
}

// TestJoinedOnce: errors that say the same are said once, with how many; all are found in it.
func TestJoinedOnce(t *testing.T) {
	timeout := errors.New("timeout: no recent network activity")
	if err := Join(nil, nil); err != nil {
		t.Errorf("none joined: %v", err)
	}
	if got := Join(timeout).Error(); got != timeout.Error() {
		t.Errorf("one: %q", got)
	}
	var errs []error
	for range 9 {
		errs = append(errs, fmt.Errorf("session xhttp: QUIC: %w", timeout))
	}
	errs = append(errs, &net.OpError{Op: "dial", Err: io.EOF})
	err := fmt.Errorf("chain: %w", Join(errs...))
	if got, want := err.Error(), "chain: session xhttp: QUIC: timeout: no recent network activity (9 times)\ndial: EOF"; got != want {
		t.Errorf("ten: %q, want %q", got, want)
	}
	var op *net.OpError
	if !errors.Is(err, timeout) || !errors.Is(err, io.EOF) || !errors.As(err, &op) {
		t.Error("one of those joined is not found")
	}
}
