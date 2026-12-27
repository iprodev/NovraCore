// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/router"
)

const (
	// webhooksAtOnce is how many POSTs there are at once; what comes while they are
	// all waiting for an answer is not told.
	webhooksAtOnce = 16
	webhookTime    = 5 * time.Second
	// maxDeduplication is a week.
	maxDeduplication = 7 * 24 * 60 * 60
)

// An event is what a webhook is told of a connection: what Xray's is, under the same names,
// for programs made for that.
type event struct {
	Email          *string `json:"email"`
	Level          *int    `json:"level"`
	Protocol       *string `json:"protocol"`
	Network        *string `json:"network"`
	Source         *string `json:"source"`
	Destination    *string `json:"destination"`
	OriginalTarget *string `json:"originalTarget"`
	RouteTarget    *string `json:"routeTarget"`
	InboundTag     *string `json:"inboundTag"`
	InboundName    *string `json:"inboundName"`
	InboundLocal   *string `json:"inboundLocal"`
	OutboundTag    *string `json:"outboundTag"`
	Time           int64   `json:"ts"`
}

// webhookTo reads where a webhook goes: an address, and the Unix socket it is at, if one.
func webhookTo(s string) (address, socket string, err error) {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "@") {
		socket, path, found := strings.Cut(s, ":/")
		if len(strings.TrimLeft(socket, "/@")) == 0 {
			return "", "", fmt.Errorf("%q is not a socket", s)
		}
		if name, padded := strings.CutPrefix(socket, "@@"); padded {
			// As HAProxy has them: filled up with zeros.
			socket = "@" + name + strings.Repeat("\x00", max(107-len(name), 0))
		}
		if !found {
			path = ""
		}
		return "http://localhost/" + path, socket, nil
	}
	return s, "", checkURL(s)
}

func checkWebhook(w *router.Webhook) error {
	if w == nil {
		return nil
	}
	if _, _, err := webhookTo(w.URL); err != nil {
		return fmt.Errorf("url: %w", err)
	}
	if w.Deduplication < 0 || w.Deduplication > maxDeduplication {
		return fmt.Errorf("deduplication: seconds, from 0 to %d", maxDeduplication)
	}
	for name, value := range w.Headers {
		if name == "" || strings.ContainsAny(name, " \t\r\n:") || strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("headers: %q is not a header", name)
		}
	}
	return nil
}

// webhooks tell those the rules name of the connections they fit. What they told lately
// outlives a change of the rules.
type webhooks struct {
	now    func() time.Time
	busy   chan struct{}
	failed *logsum.Folder

	mu    sync.Mutex
	told  map[toldOf]time.Time // until when it is not told again
	swept time.Time
}

// toldOf is what a webhook was told of: by its address, and the user.
type toldOf struct{ url, who string }

func newWebhooks(log *slog.Logger, now func() time.Time) *webhooks {
	return &webhooks{
		now: now, busy: make(chan struct{}, webhooksAtOnce), told: map[toldOf]time.Time{},
		failed: logsum.New(log, slog.LevelWarn, "a webhook of the routing could not be told", 10*time.Minute),
	}
}

// fire tells w of an event, unless it was told of who a short while ago. It does not wait.
func (h *webhooks) fire(w *router.Webhook, who string, ev event) {
	if w.Deduplication > 0 && who != "" && !h.first(toldOf{w.URL, who}, time.Duration(w.Deduplication)*time.Second) {
		return
	}
	select {
	case h.busy <- struct{}{}:
	default:
		h.say(w.URL, errors.New("the ones before it still wait for an answer"))
		return
	}
	go func() {
		defer func() { <-h.busy }()
		if err := post(w, ev); err != nil {
			h.say(w.URL, err)
		}
	}()
}

// say logs that a webhook was not told. Its address may hold a secret: the log has the host.
func (h *webhooks) say(to string, err error) {
	if u, bad := url.Parse(to); bad == nil && u.Host != "" {
		to = u.Host
	}
	h.failed.Add(to, "to", to, "err", err)
}

// first reports whether of was not told within the time before, and notes that it is now.
func (h *webhooks) first(of toldOf, again time.Duration) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if now.Sub(h.swept) > time.Minute {
		h.swept = now
		for k, until := range h.told {
			if !now.Before(until) {
				delete(h.told, k)
			}
		}
	}
	if until, told := h.told[of]; told && now.Before(until) {
		return false
	}
	h.told[of] = now.Add(again)
	return true
}

// post sends one event.
func post(w *router.Webhook, ev event) error {
	to, socket, err := webhookTo(w.URL)
	if err != nil {
		return err
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), webhookTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for name, value := range w.Headers {
		req.Header.Set(name, value)
		if strings.EqualFold(name, "Host") {
			req.Host = value
		}
	}
	client := http.DefaultClient
	if socket != "" {
		t := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
		defer t.CloseIdleConnections()
		client = &http.Client{Transport: t}
	}
	resp, err := client.Do(req)
	if err != nil {
		var of *url.Error
		if errors.As(err, &of) {
			err = of.Err // without the address
		}
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 400 {
		return errors.New("it answered " + strconv.Itoa(resp.StatusCode))
	}
	return nil
}

// eventOf is what a webhook is told of a connection that a rule sends to an outbound.
func eventOf(who asker, q router.Query, outbound string, now time.Time) event {
	said := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	target := net.JoinHostPort(q.Dst.Host(), strconv.Itoa(int(q.Dst.Port())))
	ev := event{
		Email: said(who.user), Protocol: said(q.Protocol), Network: said(q.Network), Destination: said(target),
		OriginalTarget: said(q.Network + ":" + target), OutboundTag: said(outbound), Time: now.Unix(),
	}
	if q.Name != "" {
		ev.Destination = said(net.JoinHostPort(q.Name, strconv.Itoa(int(q.Dst.Port()))))
	}
	if len(who.from) > 0 {
		ev.Source = said(who.from[0].String())
	}
	for _, tag := range who.inbounds {
		if kind, _, one := strings.Cut(tag, ":"); one {
			ev.InboundName, ev.InboundTag = said(kind), said(tag)
			break
		} else if ev.InboundTag == nil {
			ev.InboundName, ev.InboundTag = said(kind), said(tag)
		}
	}
	return ev
}
