// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/testpeer"
)

// While connected a page is asked for through the tunnel, and directly where that fails: but
// not where it answered with a certificate that is not taken. It is the same one from anywhere,
// and asking for it directly only shows the network where the page is.
func TestACertificateThatIsNotTakenIsNotAskedForDirectly(t *testing.T) {
	var conns atomic.Int32
	page := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, pageBody) }))
	page.Config.ErrorLog = log.New(io.Discard, "", 0)
	page.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	page.StartTLS()
	defer page.Close()
	at := page.Listener.Addr().String()
	sum := sha256.Sum256(page.Certificate().Raw)
	pin := hex.EncodeToString(sum[:])

	w := testpeer.NewExits()
	e := running(t, w, nil)
	e.healthInterval = time.Hour
	if err := e.Connect(context.Background(), profileOf("a"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	for _, c := range []struct {
		name, fragment string
		through        string // where a stream to the page through the tunnel ends
		taken          bool   // the page is had
		conns          int32  // to the page's server, however they came
	}{
		{"no pin, and no one vouches for it", "", at, false, 1},
		{"another's pin", "#pin=" + strings.Repeat("00", sha256.Size), at, false, 1},
		{"its own pin", "#pin=" + pin, at, true, 1},
		{"not reached through the tunnel", "#pin=" + pin, closed.Addr().String(), true, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			w.Forward(at, c.through)
			w.Reached()
			conns.Store(0)
			f, err := e.FetchPage(t.Context(), "https://"+at+"/s/token"+c.fragment, "text/plain", "", nil)
			if c.taken != (err == nil && string(f.Body) == pageBody) {
				t.Errorf("%q, %v", f.Body, err)
			}
			if refused := new(tls.CertificateVerificationError); !c.taken && !errors.As(err, &refused) {
				t.Errorf("the error is not the certificate's: %v", err)
			}
			if got := strings.Join(w.Reached(), " "); got != at {
				t.Errorf("asked of the tunnel: %q", got)
			}
			if n := conns.Load(); n != c.conns {
				t.Errorf("%d connections to the page, want %d", n, c.conns)
			}
		})
	}
}
