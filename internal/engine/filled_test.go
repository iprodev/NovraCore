// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/server"
)

// Every kind of way but one over DNS is filled by the server over its own
// connection, in each of its forms, and so known to carry.
func TestEveryKindOfWayIsFilled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer page.Close()
	at := func() string { return fmt.Sprintf("127.0.0.1:%d", freePort(t)) }
	quic, rtc, x, tls, plain := at(), at(), at(), at(), at()
	p := serveWays(t, ctx, nil,
		server.Inbound{Type: server.InboundTLS, Listen: tls, Address: tls, Name: "t.novra.test", Forms: []string{config.FormWhole, config.FormPieces}},
		server.Inbound{Type: server.InboundQUIC, Listen: quic, Address: quic, Name: "q.novra.test"},
		server.Inbound{Type: server.InboundWebRTC, Listen: rtc, Address: rtc, User: "novraice", Secret: "alongenoughsecretforICE1"},
		server.Inbound{Type: server.InboundXHTTP, Listen: x, Address: x, Name: "x.novra.test", Path: "/k3v9q2m7x1"},
		server.Inbound{Type: server.InboundScrambled, Listen: plain, Address: plain, Secret: "a-long-enough-secret", Forms: []string{config.FormWhole, config.FormUneven}},
	)
	e := New(Config{Registry: builtin.Registry(), Logger: testLog(t)})
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { e.Run(ectx); close(stopped) }()
	defer func() { stopEngine(); <-stopped }()
	r, err := e.Ping(ctx, []config.Profile{p}, PingOptions{URL: page.URL, Ways: true, Forms: true, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, w := range r[0].Ways {
		c := p.Chains[w.Way]
		want := string(healthy)
		if c.OverDNS() {
			want = ""
		}
		t.Logf("%s: %d ms, %q", c.Stages(), w.MS, w.Health)
		if w.MS == 0 || w.Health != want {
			t.Errorf("%s: %+v", c.Stages(), w)
		}
		kinds[kindOf(c)] = true
	}
	if len(kinds) < 7 {
		t.Errorf("only %v were tried", kinds)
	}
}
