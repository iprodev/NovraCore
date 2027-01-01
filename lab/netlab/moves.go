// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// kindsKnown are the kinds of way -kinds takes.
//
// Those with own begin with what is written for the client's network; hop is quic over the
// server's many ports, scrambled; webrtc-relay is webrtc through the server's own relay.
var kindsKnown = []string{"cdn", "xhttp", "h3-stun", "h3-dns", "h3", "h3-own", "quic", "quic-own", "hop", "hop-own", "webrtc", "webrtc-relay", "reality", "scrambled", "ssh", "tls", "web", "web-h3-stun", "web-h3-dns", "web-h3", "web-h3-own", "dns", "true-dns"}

func oneOfEach(way string) bool {
	way = strings.Replace(strings.Replace(way, "real3r", "real3", 1), "real3", "real", 1)
	return way == "every" || way == "every-cdn-first" || way == "twenty" || slices.Contains([]string{"real", "real-dns", "real-true-dns", "real-tls", "tls-real", "real-web", "web-real"}, way)
}

// everyWay are the server's ways with -way every, or, the CDN's ahead of the
// others, every-cdn-first: one of each kind, in the forms that it gives by itself;
// or, with real, those of the project's own servers in the order they are there; or,
// with twenty, TCP's first.
// What goes through the CDN comes to a port of its own for a WebSocket and for
// requests.
func everyWay(way string) (out []any) {
	// real3: REALITY as a server has it that was set up without a word on its forms; and
	// real3r: ahead of the others.
	formsOfReality := []string{"whole"}
	if strings.Contains(way, "real3r") {
		way = strings.Replace(way, "real3r", "real3", 1)
		defer func() {
			slices.SortStableFunc(out, func(a, b any) int {
				first := func(x any) int {
					if x.(map[string]any)["type"] == "reality" {
						return 0
					}
					return 1
				}
				return first(a) - first(b)
			})
		}()
	}
	if strings.Contains(way, "real3") {
		way, formsOfReality = strings.Replace(way, "real3", "real", 1), []string{"whole", "pieces", "sni"}
	}
	kinds := []string{"quic", "reality", "tls", "scrambled", "webrtc", "ssh", "xhttp", "cdn"}
	switch way {
	case "every-cdn-first":
		kinds = append(kinds[6:], kinds[:6]...)
	case "real":
		kinds = []string{"cdn", "scrambled", "webrtc", "quic", "reality", "xhttp", "ssh"}
	case "real-dns", "real-true-dns", "real-tls", "real-web":
		kinds = []string{"cdn", "scrambled", "webrtc", "quic", "reality", "xhttp", "ssh", strings.TrimPrefix(way, "real-")}
	case "tls-real", "web-real":
		kinds = []string{strings.TrimSuffix(way, "-real"), "cdn", "scrambled", "webrtc", "quic", "reality", "xhttp", "ssh"}
	case "twenty":
		kinds = []string{"cdn", "reality", "xhttp", "quic", "webrtc", "ssh", "scrambled"}
	}
	for _, k := range kinds {
		in := inboundOf(k)
		delete(in, "forms")
		if strings.Contains(way, "real") {
			switch k {
			case "scrambled":
				in["forms"] = []string{"whole", "uneven"}
			case "quic":
				in["forms"], in["ports"] = []string{"whole", "stun", "dns"}, "20000-20099"
			case "reality":
				in["forms"] = formsOfReality
			}
		}
		if k == "xhttp" {
			in["listen"], in["path"], in["http3"] = serverAddr+requestsPort, requestsPath, true
		}
		if k == "quic" { // the CDN is on this machine too, and serves HTTP/3 at its own address
			in["listen"] = serverAddr + ":443"
		}
		out = append(out, in)
	}
	return out
}

const (
	requestsPort = ":8080"
	requestsPath = "/another-path-of-the-labs"
)

const realName = "www.lab.test"

func splitKinds(s string) []string { return split(s) }

// inboundOf is the server's way of a kind.
func inboundOf(kind string) map[string]any {
	switch kind {
	case "cdn":
		return map[string]any{"type": "cdn", "listen": serverAddr + ":80", "address": cdnAddr, "host": cdnName, "path": "/a-path-of-the-labs", "forms": []string{"whole"}}
	case "xhttp", "h3-stun", "h3-dns", "h3", "h3-own":
		return map[string]any{"type": "xhttp", "listen": serverAddr + ":80", "address": cdnAddr, "host": cdnName, "path": "/a-path-of-the-labs", "http3": kind != "xhttp", "forms": []string{"whole"}}
	case "quic", "quic-own", "hop", "hop-own":
		return map[string]any{"type": "quic", "listen": ":443", "address": serverAddr, "name": "lab.test"}
	case "webrtc":
		return map[string]any{"type": "webrtc", "listen": ":3478", "address": serverAddr, "user": "abcd", "secret": "aLongEnoughIcePassword24"}
	case "webrtc-relay":
		return map[string]any{"type": "webrtc", "listen": ":3479", "address": serverAddr, "user": "abcd", "secret": "aLongEnoughIcePassword24", "relays": []any{map[string]any{"own": true}}}
	case "turn":
		return map[string]any{"type": "turn", "listen": ":3478", "address": serverAddr, "secret": "what-the-relay-goes-by"}
	case "reality":
		return map[string]any{"type": "reality", "listen": ":8443", "address": serverAddr, "target": siteAddr + ":443", "server_names": []string{realName}, "forms": []string{"whole"}}
	case "scrambled":
		return map[string]any{"type": "scrambled", "listen": ":9443", "address": serverAddr, "secret": "a-secret-to-scramble-with"}
	case "ssh":
		return map[string]any{"type": "ssh", "listen": ":2222", "address": serverAddr, "user": "ops", "secret": "a-long-enough-secret"}
	case "dns":
		return map[string]any{"type": "dns", "listen": serverAddr + ":53", "zone": "t.lab.test", "resolvers": []string{serverAddr}}
	case "true-dns":
		return map[string]any{"type": "dns", "listen": serverAddr + ":53", "zone": strings.TrimSuffix(labZone, ".")}
	case "tls":
		return map[string]any{"type": "tls", "listen": serverAddr + ":443", "address": serverAddr, "name": "lab.test", "forms": []string{"whole"}}
	case "web", "web-h3-stun", "web-h3-dns", "web-h3", "web-h3-own":
		return map[string]any{"type": "xhttp", "listen": webAddr + ":443", "address": webAddr, "name": "web.lab.test", "path": "/a-third-path-of-the-labs", "http3": kind != "web", "forms": []string{"whole"}}
	}
	fatal(fmt.Errorf("no kind of way %q", kind))
	return nil
}

// isOf reports whether a link's session, by its options, is of a kind.
func isOf(kind string, s map[string]any) bool {
	switch kind {
	case "xhttp":
		return s["type"] == "xhttp" && s["http3"] != true && s["host"] != nil
	case "web":
		return s["type"] == "xhttp" && s["http3"] != true && s["host"] == nil
	case "h3", "h3-stun", "h3-dns", "h3-own", "web-h3", "web-h3-stun", "web-h3-dns", "web-h3-own":
		over3, straight := strings.CutPrefix(kind, "web-")
		first, _ := s["first"].(string)
		return s["type"] == "xhttp" && s["http3"] == true && (s["host"] == nil) == straight && strings.TrimPrefix(strings.TrimPrefix(over3, "h3"), "-") == first
	case "quic", "hop", "scrambled":
		return s["type"] == strings.Replace(kind, "hop", "quic", 1) && s["first"] == nil
	case "quic-own", "hop-own":
		return s["type"] == "quic" && s["first"] == "own"
	case "dns", "true-dns":
		return s["type"] == "noise-kcp"
	case "webrtc", "webrtc-relay":
		return s["type"] == "webrtc" && (s["relays"] != nil) == (kind == "webrtc-relay")
	}
	return s["type"] == kind
}

// got is what comes to the sink, by when.
var got struct {
	sync.Mutex
	at    []time.Time
	bytes []int64
	sum   int64
}

// sinks are where uploads go, and REALITY's real site.
func sinks() error {
	ln, err := net.Listen("tcp4", siteAddr+":9")
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 64<<10)
				for {
					n, err := c.Read(b)
					if n > 0 {
						got.Lock()
						got.sum += int64(n)
						got.at, got.bytes = append(got.at, time.Now()), append(got.bytes, got.sum)
						got.Unlock()
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	// What is uploaded beside the client is not counted with what goes through it.
	beside, err := net.Listen("tcp4", siteAddr+":10")
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := beside.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: realName}, DNSNames: []string{realName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	real, err := tls.Listen("tcp4", siteAddr+":443", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		return err
	}
	go http.Serve(real, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "the real site") }))
	return nil
}

// move is a big thing moved, up or down.
type move struct {
	mu         sync.Mutex
	size       int64
	began, end time.Time
	err        error
	// down's bytes, by when.
	at    []time.Time
	bytes []int64
	sum   int64
	each  []int64 // what each of several downloads had
}

// moves uploads, or downloads, or both, beside the rest, and has the run end five
// seconds after.
func (u *user) moves(ctx context.Context, done context.CancelFunc, o *options) {
	var all sync.WaitGroup
	move := func(m *move, mb float64, over func(context.Context) error) {
		m.size = int64(mb * 1e6)
		all.Go(func() {
			time.Sleep(o.uploadAt)
			m.mu.Lock()
			m.began = time.Now()
			m.mu.Unlock()
			err := over(ctx)
			m.mu.Lock()
			m.end, m.err = time.Now(), err
			m.mu.Unlock()
		})
	}
	n := max(o.streams, 1)
	if o.download > 0 {
		move(&u.big, o.download, func(ctx context.Context) error {
			errs := make(chan error, n)
			u.big.each = make([]int64, n)
			for i := range n {
				go func() { errs <- u.down(ctx, &u.big, i) }()
			}
			var err error
			for range n {
				err = cmp.Or(err, <-errs)
			}
			return err
		})
		if o.upload > 0 {
			move(&u.upBeside, o.upload, func(ctx context.Context) error { return u.upOver(ctx, u.upBeside.size, 1) })
		}
	} else {
		move(&u.big, o.upload, func(ctx context.Context) error { return u.upOver(ctx, u.big.size, n) })
	}
	go func() { all.Wait(); time.AfterFunc(5*time.Second, done) }()
}

// upOver sends size bytes over so many connections at once.
func (u *user) upOver(ctx context.Context, size int64, n int) error {
	errs := make(chan error, n)
	for range n {
		go func() { errs <- u.up(ctx, size/int64(n), size/int64(n)*int64(n)) }()
	}
	var err error
	for range n {
		err = cmp.Or(err, <-errs)
	}
	return err
}

// up sends size bytes, and waits for all of them to have come.
func (u *user) up(ctx context.Context, size, whole int64) error {
	c, err := dial(u.cl, 9, 10*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	b := make([]byte, 16<<10)
	rand.Read(b)
	for left := size; left > 0; left -= int64(len(b)) {
		if _, err := c.Write(b[:min(left, int64(len(b)))]); err != nil {
			return err
		}
	}
	for ctx.Err() == nil {
		got.Lock()
		all := got.sum >= whole
		got.Unlock()
		if all {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return ctx.Err()
}

// down is the ith of the downloads of m.
func (u *user) down(ctx context.Context, m *move, i int) error {
	c, err := dial(u.cl, 80, 60*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	fmt.Fprintf(c, "GET /%d HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n", m.size)
	b := make([]byte, 64<<10)
	for {
		n, err := c.Read(b)
		m.mu.Lock()
		m.sum += int64(n)
		m.each[i] += int64(n)
		m.at, m.bytes = append(m.at, time.Now()), append(m.bytes, m.sum)
		over := m.sum >= m.size
		m.mu.Unlock()
		if over || err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// moved is a big move's numbers.
type moved struct {
	Name string    `json:"name"`
	Way  string    // up or down
	Each []float64 `json:"each,omitempty"` // KB of each of several downloads
	// KB is how much came, in Seconds; KBs, how fast; Share, of the line's
	// rate, in per cent.
	KB, Seconds, KBs, Share float64
	Whole                   bool
	// Gap is the longest nothing came.
	Gap, GapAt float64
	Messages   int
	InTime     float64 // per cent within 3 s
	Mid, P95   float64
	Most       float64
	Connected  float64
	Verdicts   int `json:"verdicts"`
	Lost       int `json:"lost"`
	Moves      int `json:"moves"`
	Again      int `json:"again"`
	Suspected  int `json:"suspected"`
	// Back is, after a cut, how long until the upload went on; Found, until the
	// client said that nothing comes any more.
	Back  float64 `json:"back,omitempty"`
	Found float64 `json:"found,omitempty"`
}

func (m *move) report(o *options, u *user, l *line, log []byte, up bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	at, bytes := m.at, m.bytes
	rate := l.down.rate
	if up {
		got.Lock()
		at, bytes = slices.Clone(got.at), slices.Clone(got.bytes)
		got.Unlock()
		rate = l.up.rate
	}
	r := moved{Name: o.name, Whole: m.err == nil && !m.end.IsZero()}
	end := m.end
	if end.IsZero() {
		end = time.Now()
	}
	if len(bytes) > 0 {
		r.KB = float64(bytes[len(bytes)-1]) / 1000
	}
	r.Seconds = end.Sub(m.began).Seconds()
	r.KBs = r.KB / r.Seconds
	r.Share = 100 * r.KBs * 1000 / rate
	last := m.began
	for _, t := range append(slices.Clone(at), end) {
		if g := t.Sub(last).Seconds(); g > r.Gap {
			r.Gap, r.GapAt = g, last.Sub(m.began).Seconds()
		}
		last = t
	}
	if cut := o.rule.cut; !cut.IsZero() {
		// What came just after the cut had passed it already.
		r.Back = -1
		for _, t := range at {
			if t.Sub(cut) > o.rtt+300*time.Millisecond {
				r.Back = t.Sub(cut).Seconds()
				break
			}
		}
		for _, line := range strings.Split(string(log), "\n") {
			if !strings.Contains(line, "nothing comes on the connection any more though") && !strings.Contains(line, "a way does not answer; the others carry") {
				continue
			}
			if at, ok := saidAt(line); ok && at.After(cut) {
				r.Found = at.Sub(cut).Seconds()
				break
			}
		}
	}
	// The messages sent while it went.
	var took []float64
	inTime := 0
	for i, sent := range u.sent {
		if sent.Before(m.began) || sent.After(end) {
			continue
		}
		r.Messages++
		d, ok := u.took[i]
		if !ok {
			d = time.Hour
		}
		if d <= 3*time.Second {
			inTime++
		}
		took = append(took, d.Seconds())
	}
	slices.Sort(took)
	if n := len(took); n > 0 {
		r.InTime = 100 * float64(inTime) / float64(n)
		r.Mid, r.P95, r.Most = took[n/2], took[n*95/100], took[n-1]
	}
	for _, line := range strings.Split(string(log), "\n") {
		has := func(s string) int {
			if strings.Contains(line, s) {
				return 1
			}
			return 0
		}
		r.Verdicts += has("the network stopped the connection before, not the line")
		r.Lost += has("a way to the server was lost")
		r.Moves += has("moved to another way")
		r.Again += has("the connection was lost; connecting again")
		r.Suspected += has("nothing comes on the connection any more though")
	}
	if r.Way = "down"; up {
		r.Way = "up"
	}
	for _, n := range m.each {
		r.Each = append(r.Each, float64(n)/1000)
	}
	fmt.Printf("%-30s %5.0f KB in %6.1f s = %6.1f KB/s, %5.1f %% of the line, whole %v; longest gap %4.1f s at %5.1f s", r.Name, r.KB, r.Seconds, r.KBs, r.Share, r.Whole, r.Gap, r.GapAt)
	if r.Back != 0 {
		fmt.Printf("; found %.2f s after the cut, went on %.1f s after", r.Found, r.Back)
	}
	fmt.Printf("\n%-30s messages %d: %5.1f %% within 3 s, mid %.2f s, 95 %% %.2f s, most %.1f s; verdicts %d, lost %d, moves %d, again %d, suspected %d\n", "", r.Messages, r.InTime, r.Mid, r.P95, r.Most, r.Verdicts, r.Lost, r.Moves, r.Again, r.Suspected)
	if o.besideDown > 0 {
		b := float64(besideDownBytes.Load()) / 1000 / time.Since(m.began).Seconds()
		fmt.Printf("%-30s beside: %.1f KB/s over plain TCP, %.0f %% of what both had\n", "", b, 100*b/(b+r.KBs))
	}
	if o.seconds {
		var s []int64
		var had int64
		for i, t := range at {
			for k := int(t.Sub(m.began) / time.Second); len(s) <= k; {
				s = append(s, 0)
			}
			s[len(s)-1] += bytes[i] - had
			had = bytes[i]
		}
		fmt.Printf("%-30s by the second from %.1f s after it connected, KB:", "", m.began.Sub(u.began).Seconds())
		for _, n := range s {
			fmt.Printf(" %d", n/1000)
		}
		fmt.Println()
	}
	if o.results != "" {
		b, _ := json.Marshal(r)
		if f, err := os.OpenFile(o.results+".moves", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			f.Write(append(b, '\n'))
			f.Close()
		}
	}
}
