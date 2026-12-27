// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"testing"

	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/transport"
)

// A way that comes up behind a decoy, and is stopped before the session's own
// connection is made on it, is made again behind another name, once each; not
// where that is none of the name's doing, nor where none was shown. What is
// learned is kept, and told of.
func TestAWayStoppedBehindANameIsMadeBehindAnother(t *testing.T) {
	names := []string{"a.example.test", "b.example.test", "c.example.test"}
	for what, tc := range map[string]struct {
		errs         []error // of each try, in turn
		shows        bool
		tries, fared int
		up           bool
	}{
		"cut, then silent, then up":      {[]error{fmt.Errorf("reading: %w", io.ErrUnexpectedEOF), errDeadline, nil}, true, 3, 2, true},
		"every name":                     {[]error{io.EOF, io.EOF, io.EOF, io.EOF}, true, 3, 3, false},
		"the server's own word":          {[]error{errors.New("the server answered 404")}, true, 1, 0, false},
		"with its own name to be seen":   {[]error{io.EOF, nil}, false, 1, 0, false},
		"up at once, behind a good name": {[]error{nil}, true, 1, 0, true},
	} {
		t.Run(what, func(t *testing.T) {
			var stoppedAt []string
			ways := transport.CDNWays{Names: names, Known: decoy.NewKnown(decoy.Kept{}, nil, nil), Fared: func(name string, stopped bool) {
				if stopped {
					stoppedAt = append(stoppedAt, name)
				}
			}}
			s := &helloTLS{ways: func() transport.CDNWays { return ways }}
			tries := 0
			l, err := s.eachName(t.Context(), func(context.Context) (*leg, string, error) {
				err := tc.errs[tries]
				tries++
				shown := ""
				if tc.shows {
					shown = ways.Known.Order(names)[0]
				}
				if err != nil {
					return nil, shown, err
				}
				return &leg{shown: shown}, shown, nil
			})
			if tries != tc.tries || (err == nil) != tc.up || (l != nil) != tc.up {
				t.Errorf("%d tries, %v", tries, err)
			}
			if !slices.Equal(stoppedAt, names[:tc.fared]) {
				t.Errorf("told of as stopped: %v", stoppedAt)
			}
		})
	}
}

// That a decoy got an answer is in the ordinary log once for each name, however many
// connections a way makes behind it; over short ones they are several a second.
func TestTheLogSaysOnceForEachNameThatADecoyWasAnswered(t *testing.T) {
	s := &helloTLS{}
	for i, name := range []string{"a.example.test", "a.example.test", "b.example.test", "a.example.test", "b.example.test"} {
		want := slog.LevelDebug
		if i == 0 || i == 2 {
			want = slog.LevelInfo
		}
		if got := s.says(name); got != want {
			t.Errorf("connection %d, behind %s: %v, want %v", i+1, name, got, want)
		}
	}
}
