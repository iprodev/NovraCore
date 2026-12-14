// SPDX-License-Identifier: AGPL-3.0-or-later

// Package hostwebtest is a host's web stack for tests: Go's own HTTP
// client doing what Cronet does for the app, with the authorities it is
// given.
package hostwebtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strings"
	"sync"

	"github.com/iprodev/novracore/internal/hostweb"
)

// Host is a web stack whose answers go to a Bridge.
type Host struct {
	Bridge *hostweb.Bridge
	client *http.Client
	mu     sync.Mutex
	stop   map[int64]context.CancelFunc
	// Asked is every request's method, url and where it connected.
	Asked []string
}

// New returns a host, its Bridge, trusting roots (the system's if nil).
func New(roots *x509.CertPool) *Host {
	h := &Host{stop: map[int64]context.CancelFunc{}}
	h.client = &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if to, ok := ctx.Value(addressKey{}).(string); ok && to != "" {
				addr = to
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}}
	h.Bridge = hostweb.New(h)
	return h
}

type addressKey struct{}

func (h *Host) Request(id int64, method, url, address, headers string, body []byte, http3 bool) error {
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), addressKey{}, address))
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		cancel()
		return err
	}
	if len(body) == 0 {
		req.Body = nil
	}
	hdr, _ := textproto.NewReader(bufio.NewReader(strings.NewReader(strings.TrimRight(headers, "\n") + "\n\n"))).ReadMIMEHeader()
	req.Header = http.Header(hdr)
	h.mu.Lock()
	h.stop[id] = cancel
	asked := method + " " + url + " " + address
	if http3 {
		asked += " h3"
	}
	h.Asked = append(h.Asked, asked)
	h.mu.Unlock()
	go func() {
		defer func() {
			h.mu.Lock()
			delete(h.stop, id)
			h.mu.Unlock()
			cancel()
		}()
		resp, err := h.client.Do(req)
		if err != nil {
			h.Bridge.End(id, err.Error())
			return
		}
		defer resp.Body.Close()
		var lines strings.Builder
		for name, values := range resp.Header {
			for _, v := range values {
				fmt.Fprintf(&lines, "%s: %s\n", name, v)
			}
		}
		h.Bridge.Response(id, resp.StatusCode, lines.String())
		buf := make([]byte, 16<<10)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				h.Bridge.Data(id, append([]byte(nil), buf[:n]...))
			}
			if err != nil {
				if err == io.EOF {
					h.Bridge.End(id, "")
				} else {
					h.Bridge.End(id, err.Error())
				}
				return
			}
		}
	}()
	return nil
}

func (h *Host) Cancel(id int64) {
	h.mu.Lock()
	cancel := h.stop[id]
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Requests is how many requests were asked of the host.
func (h *Host) Requests() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.Asked)
}
