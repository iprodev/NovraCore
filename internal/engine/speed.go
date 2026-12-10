// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// DefaultSpeedURL is where Speed measures unless it is told otherwise:
// Cloudflare's speed test, which answers GET /__down?bytes=n with n bytes
// and takes what is sent to POST /__up.
const DefaultSpeedURL = "https://speed.cloudflare.com"

const (
	// speedPings is how many small requests the latency is the median
	// of, after the one that opens the connection.
	speedPings = 5
	// speedPingTimeout bounds one of them.
	speedPingTimeout = 10 * time.Second
	// speedDown and speedUp bound the download and the upload, and
	// speedMaxDown and speedMaxUp the bytes each may move: over a fast
	// connection they end early, which costs less of a plan and changes
	// no rate.
	speedDown, speedUp       = 8 * time.Second, 6 * time.Second
	speedMaxDown, speedMaxUp = 60_000_000, 30_000_000
	// speedDrain is how long the upload's last requests may take to be
	// answered once nothing more is sent: what is still on its way.
	speedDrain = 15 * time.Second
	// speedStreams is how many connections carry them at once, as speed
	// tests do: one TCP connection seldom fills a path that is far away.
	speedStreams = 4
	// speedDownChunk and speedUpChunk are the most one request moves; the
	// server refuses a download of more than 99,999,999 bytes.
	speedDownChunk, speedUpChunk = 25_000_000, 10_000_000
)

// Errors of Speed and Faster.
var (
	// ErrNotConnected is returned when there is no connection to measure.
	ErrNotConnected = errors.New("engine: not connected")
	// ErrBusy is returned while a speed test, or a search for a faster
	// way, is under way.
	ErrBusy = errors.New("engine: a speed test or a search for a faster way is under way")
	// ErrChanged is returned when the connection changed while it was
	// measured or searched for: what was found is not of the one there is.
	ErrChanged = errors.New("engine: the connection changed meanwhile; try again")
	// ErrSpeedURL is returned for a speed test's server that is not an
	// http or https address with no query.
	ErrSpeedURL = errors.New("engine: the speed test's server is to be an http or https address with no query")
)

// SpeedOptions say how a speed test is made.
type SpeedOptions struct {
	// URL is the server measured against: one that answers as
	// DefaultSpeedURL does, which an empty URL is.
	URL string
	// Streams is how many connections carry the download and the upload
	// at once; zero is four.
	Streams int
	// Down and Up bound the download and the upload; zero is eight and
	// six seconds.
	Down, Up time.Duration
}

// SpeedResult is what a speed test measured through the tunnel.
type SpeedResult struct {
	// URL is the server measured against, and Colo the data centre that
	// answered, where the server names it (as Cloudflare's does: FRA).
	URL  string `json:"url"`
	Colo string `json:"colo,omitempty"`
	// Chain and Network are the connection measured.
	Chain   string `json:"chain"`
	Network string `json:"network,omitempty"`
	// LatencyMS is the median time a small request took to be answered,
	// less what the server says it spent on it; JitterMS how much one
	// differed from the next, on average.
	LatencyMS int64 `json:"latency_ms"`
	JitterMS  int64 `json:"jitter_ms"`
	// DownBPS and UpBPS are in bits a second, of DownBytes and UpBytes.
	DownBPS   int64 `json:"down_bps"`
	UpBPS     int64 `json:"up_bps"`
	DownBytes int64 `json:"down_bytes"`
	UpBytes   int64 `json:"up_bytes"`
	// DownError and UpError are why one of the two moved nothing.
	DownError string `json:"down_error,omitempty"`
	UpError   string `json:"up_error,omitempty"`
}

// Speed measures the connection: the latency of small requests through
// the tunnel to a speed test's server, and how fast a download and an
// upload go, each over several connections at once. It takes up to about
// twenty seconds, and moves at most 90 MB. Only one runs at a time, and
// not while a faster way is searched for.
func (e *Engine) Speed(ctx context.Context, o SpeedOptions) (SpeedResult, error) {
	if !e.busy.CompareAndSwap(false, true) {
		return SpeedResult{}, ErrBusy
	}
	defer e.busy.Store(false)
	base, err := speedURL(o.URL)
	if err != nil {
		return SpeedResult{}, err
	}
	st := e.Status()
	if st.State != StateConnected {
		return SpeedResult{}, ErrNotConnected
	}
	chainAt := e.out.sets.Load()
	streams, down, up := o.Streams, o.Down, o.Up
	if streams <= 0 {
		streams = speedStreams
	}
	if down <= 0 {
		down = speedDown
	}
	if up <= 0 {
		up = speedUp
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			dst, err := transport.ParseAddress(address)
			if err != nil {
				return nil, err
			}
			return e.out.DialStream(ctx, dst)
		},
		// HTTP/1.1, one request on a connection at a time: the streams
		// are connections of their own, as a speed test's are.
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConnsPerHost:   streams,
		TLSHandshakeTimeout:   speedPingTimeout,
		ResponseHeaderTimeout: speedPingTimeout,
		DisableCompression:    true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	r := SpeedResult{URL: base, Chain: st.Chain, Network: st.Network}
	e.log.Info("measuring the speed through the tunnel", "url", base, "chain", st.Chain)
	if err := r.ping(ctx, client, base); err != nil {
		if ctx.Err() != nil {
			return SpeedResult{}, ctx.Err()
		}
		e.log.Warn("the speed test's server did not answer through the tunnel", "err", err)
		return SpeedResult{}, fmt.Errorf("the speed test's server did not answer through the tunnel: %w", err)
	}
	var derr, uerr error
	r.DownBPS, r.DownBytes, derr = download(ctx, client, base, streams, down)
	if ctx.Err() == nil {
		r.UpBPS, r.UpBytes, uerr = upload(ctx, client, base, streams, up)
	}
	if ctx.Err() != nil {
		return SpeedResult{}, ctx.Err()
	}
	if derr != nil {
		r.DownError = derr.Error()
	}
	if uerr != nil {
		r.UpError = uerr.Error()
	}
	if e.out.sets.Load() != chainAt {
		return SpeedResult{}, ErrChanged
	}
	e.log.Info("the speed through the tunnel", "chain", r.Chain, "colo", r.Colo,
		"latency", time.Duration(r.LatencyMS)*time.Millisecond, "jitter", time.Duration(r.JitterMS)*time.Millisecond,
		"down", mbit(r.DownBPS), "up", mbit(r.UpBPS), "moved", fmt.Sprintf("%.1f MB", float64(r.DownBytes+r.UpBytes)/1e6))
	return r, nil
}

// speedURL returns the server of a speed test as requests are made to it,
// with no slash at its end; DefaultSpeedURL for none.
func speedURL(raw string) (string, error) {
	if raw == "" {
		return DefaultSpeedURL, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: %q", ErrSpeedURL, raw)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// mbit writes a rate in bits a second for a person.
func mbit(bps int64) string {
	return fmt.Sprintf("%.2f Mbit/s", float64(bps)/1e6)
}

// ping makes small requests on one connection, and notes the median time
// they took, less what the server spent on them, and their jitter.
func (r *SpeedResult) ping(ctx context.Context, client *http.Client, base string) error {
	var took []time.Duration
	for i := 0; i <= speedPings; i++ {
		pctx, cancel := context.WithTimeout(ctx, speedPingTimeout)
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, base+"/__down?bytes=0", nil)
		if err != nil {
			cancel()
			return err
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			return err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		rtt := time.Since(start)
		cancel()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("the server answered %s", resp.Status)
		}
		if r.Colo == "" {
			r.Colo = resp.Header.Get("Cf-Meta-Colo")
		}
		if i == 0 {
			continue // it opened the connection
		}
		took = append(took, max(rtt-serverTime(resp.Header), 0))
	}
	var jitter time.Duration
	for i := 1; i < len(took); i++ {
		d := took[i] - took[i-1]
		jitter += max(d, -d)
	}
	r.JitterMS = (jitter / time.Duration(len(took)-1)).Milliseconds()
	sorted := slices.Clone(took)
	slices.Sort(sorted)
	r.LatencyMS = sorted[len(sorted)/2].Milliseconds()
	return nil
}

// serverTime is what the server says it spent on a request, in its
// Server-Timing header: the longest of the durations it lists.
func serverTime(h http.Header) time.Duration {
	var longest time.Duration
	for _, v := range h.Values("Server-Timing") {
		for entry := range strings.SplitSeq(v, ",") {
			for param := range strings.SplitSeq(entry, ";") {
				value, ok := strings.CutPrefix(strings.TrimSpace(param), "dur=")
				if !ok {
					continue
				}
				ms, err := strconv.ParseFloat(strings.Trim(value, `"`), 64)
				if err == nil && ms > 0 {
					longest = max(longest, time.Duration(ms*float64(time.Millisecond)))
				}
			}
		}
	}
	return longest
}

// meter counts what a transfer moved, and when its first and last bytes
// moved.
type meter struct {
	bytes       atomic.Int64
	first, last atomic.Int64 // in nanoseconds since the epoch
}

func (m *meter) add(n int) int64 {
	now := time.Now().UnixNano()
	m.first.CompareAndSwap(0, now)
	m.last.Store(now)
	return m.bytes.Add(int64(n))
}

// rate returns the bits a second between the first byte and the last.
func (m *meter) rate() int64 {
	first, last := m.first.Load(), m.last.Load()
	n := m.bytes.Load()
	if n == 0 || last <= first {
		return 0
	}
	return int64(float64(n) * 8 / time.Duration(last-first).Seconds())
}

// download fetches from the server over streams connections at once for
// up to limit, or until speedMaxDown bytes have come, and returns the rate
// from the first byte to the last.
func download(ctx context.Context, client *http.Client, base string, streams int, limit time.Duration) (int64, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var (
		m    meter
		wg   sync.WaitGroup
		once sync.Once
		fail error
	)
	failed := func(err error) {
		if ctx.Err() == nil {
			once.Do(func() { fail = err })
		}
	}
	url := fmt.Sprintf("%s/__down?bytes=%d", base, speedDownChunk)
	for range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 32<<10)
			for ctx.Err() == nil {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				if err != nil {
					failed(err)
					return
				}
				resp, err := client.Do(req)
				if err != nil {
					failed(err)
					return
				}
				if resp.StatusCode != http.StatusOK {
					resp.Body.Close()
					failed(fmt.Errorf("the server answered %s", resp.Status))
					return
				}
				for {
					n, err := resp.Body.Read(buf)
					if n > 0 && m.add(n) >= speedMaxDown {
						cancel()
					}
					if err != nil {
						if !errors.Is(err, io.EOF) {
							failed(err)
						}
						break
					}
				}
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	if m.bytes.Load() == 0 {
		if fail == nil {
			fail = errors.New("nothing came")
		}
		return 0, 0, fail
	}
	return m.rate(), m.bytes.Load(), nil
}

// upload sends to the server over streams connections at once for up to
// limit, or until speedMaxUp bytes have gone, and returns the rate from
// the first byte handed to a connection to the last answer: what is on
// its way when sending stops counts once the server has it.
func upload(ctx context.Context, client *http.Client, base string, streams int, limit time.Duration) (int64, int64, error) {
	sending, stop := context.WithTimeout(ctx, limit)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, limit+speedDrain)
	defer cancel()
	var (
		m    meter
		wg   sync.WaitGroup
		once sync.Once
		fail error
	)
	failed := func(err error) {
		if ctx.Err() == nil {
			once.Do(func() { fail = err })
		}
	}
	for range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sending.Err() == nil {
				body := &zeros{sending: sending, left: speedUpChunk, m: &m}
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/__up", body)
				if err != nil {
					failed(err)
					return
				}
				req.Header.Set("Content-Type", "application/octet-stream")
				resp, err := client.Do(req)
				if err != nil {
					failed(err)
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					failed(fmt.Errorf("the server answered %s", resp.Status))
					return
				}
				m.last.Store(time.Now().UnixNano())
				if m.bytes.Load() >= speedMaxUp {
					stop()
				}
			}
		}()
	}
	wg.Wait()
	if m.last.Load() == 0 {
		// Nothing sent was answered.
		if fail == nil {
			fail = errors.New("nothing went")
		}
		return 0, 0, fail
	}
	return m.rate(), m.bytes.Load(), nil
}

// zeros is the body of an upload: up to left zero bytes, until sending
// ends or the upload has sent enough.
type zeros struct {
	sending context.Context
	left    int
	m       *meter
}

func (z *zeros) Read(p []byte) (int, error) {
	if z.left <= 0 || z.sending.Err() != nil || z.m.bytes.Load() >= speedMaxUp {
		return 0, io.EOF
	}
	n := min(len(p), z.left)
	clear(p[:n])
	z.left -= n
	now := time.Now().UnixNano()
	z.m.first.CompareAndSwap(0, now)
	z.m.bytes.Add(int64(n))
	return n, nil
}
