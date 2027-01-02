// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A network in a blackout, where only the resolvers are let be asked, and a user there who
// chats as the app Telegram does. What the line does with the queries to the resolvers, all
// of them together, is dnsLine's; what each resolver does, resolverRules'.

// dnsLine is what a network does with all the queries to resolvers together.
type dnsLine struct {
	// lo to hi is how many queries a second it lets through; its place between them is
	// another every so often. 0: any number.
	lo, hi float64
	every  time.Duration
	// soft: of the queries over so many a second each loses more of them all: so many per
	// cent for each query a second. What a mobile line did on 2 January 2027: 9 % of 60 a
	// second, 39 % of 115.
	softFrom, softBy float64
	lately           [10]int // queries, by the tenth of a second
	latelyAt         time.Time
	// dark: once it dropped one it lets nothing through at all for so long, either way.
	dark time.Duration
	// loss is how many queries, and how many answers, of 1, are lost whatever their rate.
	loss float64
	// silences are when nothing gets through, after the user is there.
	silences []struct{ from, to time.Duration }

	mu      sync.Mutex
	began   time.Time // the user is there
	now     float64
	moved   time.Time
	tokens  float64
	filled  time.Time
	darkTil time.Time

	asked, over, lost, silent atomic.Int64
}

// dnsLineOf reads "65", "20-100/6s" and "20,10s": the line lets through 65 a second; from 20
// to 100, moving each 6 s; 20, and is silent for 10 s once it was asked more.
func (d *dnsLine) set(line, silences string) error {
	if soft, ok := strings.CutPrefix(line, "soft:"); ok {
		if _, err := fmt.Sscanf(soft, "%f,%f", &d.softFrom, &d.softBy); err != nil {
			return err
		}
		line = ""
	}
	if line != "" {
		line, dark, over := strings.Cut(line, ",")
		if over {
			var err error
			if d.dark, err = time.ParseDuration(dark); err != nil {
				return err
			}
		}
		rates, every, moves := strings.Cut(line, "/")
		if moves {
			var err error
			if d.every, err = time.ParseDuration(every); err != nil {
				return err
			}
		}
		if _, err := fmt.Sscanf(rates, "%f-%f", &d.lo, &d.hi); err != nil {
			if _, err := fmt.Sscanf(rates, "%f", &d.lo); err != nil {
				return err
			}
			d.hi = d.lo
		}
	}
	for s := range strings.SplitSeq(silences, ",") {
		if s == "" {
			continue
		}
		at, lasts := span(s, "/")
		d.silences = append(d.silences, struct{ from, to time.Duration }{at, at + lasts})
	}
	return nil
}

// passes reports whether a datagram to a resolver, or from one, gets through.
func (d *dnsLine) passes(up bool) bool {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if up {
		d.asked.Add(1)
	}
	if !d.began.IsZero() {
		at := now.Sub(d.began)
		for _, s := range d.silences {
			if at >= s.from && at < s.to {
				d.silent.Add(1)
				return false
			}
		}
	}
	if now.Before(d.darkTil) {
		d.silent.Add(1)
		return false
	}
	if up && d.softBy > 0 {
		for now.Sub(d.latelyAt) >= 100*time.Millisecond {
			if now.Sub(d.latelyAt) > time.Second {
				d.lately, d.latelyAt = [10]int{}, now
				break
			}
			copy(d.lately[1:], d.lately[:9])
			d.lately[0], d.latelyAt = 0, d.latelyAt.Add(100*time.Millisecond)
		}
		d.lately[0]++
		n := 0
		for _, k := range d.lately {
			n += k
		}
		if rand.Float64() < (float64(n)-d.softFrom)*d.softBy/100 {
			d.over.Add(1)
			return false
		}
	}
	if d.loss > 0 && rand.Float64() < d.loss {
		d.lost.Add(1)
		return false
	}
	if !up || d.hi == 0 {
		return true
	}
	if d.now == 0 || d.every > 0 && now.Sub(d.moved) >= d.every {
		d.now, d.moved = d.lo+rand.Float64()*(d.hi-d.lo), now
	}
	most := max(4, d.now/4) // a quarter of a second of it at once
	if d.dark > 0 {
		most = 2 * d.now // two of them, where more than it is punished
	}
	d.tokens = min(most, d.tokens+now.Sub(d.filled).Seconds()*d.now)
	d.filled = now
	if d.tokens < 1 {
		d.over.Add(1)
		if d.dark > 0 {
			d.darkTil = now.Add(d.dark)
		}
		return false
	}
	d.tokens--
	return true
}

func (d *dnsLine) told() string {
	return fmt.Sprintf("the line was asked %d queries: %d over what it lets through, %d lost, %d in silence", d.asked.Load(), d.over.Load(), d.lost.Load(), d.silent.Load())
}

// Where what the user chats with is, and what the other programs ask.
const (
	chatAddr  = "203.0.113.20"
	otherAddr = "203.0.113.21"
)

var chatPorts = []uint16{443, 80, 5222}

// How the app Telegram on Android (tgnet, Connection.cpp) treats a connection: one with something
// unanswered on it is closed when nothing came on its socket for chatQuiet, or chatQuietAgain on
// the next port, or chatQuietUp where it sends files, and all that is not answered goes again
// from its beginning over another. What it sends is no event: only what comes is, and that it was made.
const (
	chatQuiet      = 12 * time.Second
	chatQuietAgain = 8 * time.Second
	chatQuietUp    = 25 * time.Second

	chatEvery   = 20 * time.Second
	chatSize    = 420
	chatInTime  = 5 * time.Second
	fileEvery   = 20 * time.Second
	fileSize    = 20 << 10
	programs    = 4
	programEach = 15 * time.Second
	programTill = 15 * time.Second
)

// photoParts are what a photo is sent in, each over a connection of its own.
var photoParts = []int{128 << 10, 128 << 10, 60 << 10}

// chatSites answers what the user's chat and other programs ask.
func chatSites() error {
	for _, p := range chatPorts {
		ln, err := net.Listen("tcp4", fmt.Sprintf("%s:%d", chatAddr, p))
		if err != nil {
			return err
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go chatServe(c)
			}
		}()
	}
	ln, err := net.Listen("tcp4", otherAddr+":443")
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
				if _, err := io.ReadFull(c, make([]byte, 517)); err != nil {
					return
				}
				c.Write(make([]byte, 3000))
				if _, err := io.ReadFull(c, make([]byte, 380)); err != nil {
					return
				}
				c.Write(make([]byte, 2000))
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return nil
}

var chatCame atomic.Int64 // bytes that came to the chat's server

// chatServe answers each request on c, its size and number ahead of it, with the number and
// some more.
func chatServe(c net.Conn) {
	defer c.Close()
	r := bufio.NewReaderSize(c, 64<<10)
	for {
		var h [12]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint32(h[:]))
		for left := n; left > 0; {
			k, err := io.CopyN(io.Discard, r, int64(min(left, 1<<10)))
			chatCame.Add(k)
			if left -= int(k); err != nil {
				return
			}
		}
		b := make([]byte, 160)
		copy(b, h[4:])
		if _, err := c.Write(b); err != nil {
			return
		}
	}
}

// request is something the chat sends and wants an answer to.
type request struct {
	id    uint64
	size  int
	made  time.Time
	done  chan struct{}
	took  time.Duration
	tries int
}

// chatWire carries requests over one connection at a time.
type chatWire struct {
	cl     *space
	files  bool // it sends files
	mu     sync.Mutex
	open   []*request // not answered
	kick   chan struct{}
	closed atomic.Int64 // connections closed for having been quiet
	made   atomic.Int64
}

var requestIDs atomic.Uint64

func (w *chatWire) ask(size int) *request {
	r := &request{id: requestIDs.Add(1), size: size, made: time.Now(), done: make(chan struct{})}
	w.mu.Lock()
	w.open = append(w.open, r)
	w.mu.Unlock()
	select {
	case w.kick <- struct{}{}:
	default:
	}
	return r
}

func (w *chatWire) answered(id uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i, r := range w.open {
		if r.id == id {
			r.took = time.Since(r.made)
			close(r.done)
			w.open = slices.Delete(w.open, i, i+1)
			return
		}
	}
}

func (w *chatWire) waits() bool { w.mu.Lock(); defer w.mu.Unlock(); return len(w.open) > 0 }

func (w *chatWire) run(ctx context.Context) {
	port, failed := 0, 0
	for ctx.Err() == nil {
		if !w.waits() {
			select {
			case <-ctx.Done():
				return
			case <-w.kick:
			}
			continue
		}
		quiet := chatQuiet
		if failed > 0 {
			quiet = chatQuietAgain
		}
		if w.files {
			quiet = chatQuietUp
		}
		if w.over(ctx, chatPorts[port%len(chatPorts)], quiet) {
			failed = 0
		} else {
			failed++
			port++
		}
	}
}

// over carries what there is over one connection, until it ends; worked is that something was
// answered on it.
func (w *chatWire) over(ctx context.Context, port uint16, quiet time.Duration) (worked bool) {
	w.made.Add(1)
	c, err := dialTo(w.cl, chatAddr, port, quiet)
	if err != nil {
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
		return false
	}
	c.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	defer c.Close()
	var last atomic.Int64
	event := func() { last.Store(time.Now().UnixNano()) }
	event()
	var any atomic.Bool
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		r := bufio.NewReader(c)
		for {
			b := make([]byte, 160)
			if _, err := io.ReadFull(r, b); err != nil {
				return
			}
			event()
			any.Store(true)
			w.answered(binary.BigEndian.Uint64(b))
		}
	}()
	sent := map[uint64]bool{}
	writes := make(chan *request, 64)
	defer close(writes)
	go func() {
		for r := range writes {
			b := make([]byte, 12+r.size)
			binary.BigEndian.PutUint32(b, uint32(r.size))
			binary.BigEndian.PutUint64(b[4:], r.id)
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	}()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		w.mu.Lock()
		for _, r := range w.open {
			if !sent[r.id] {
				if len(sent) == 0 || len(w.open) == 1 {
					event() // with nothing unanswered before, its time begins as it is sent
				}
				sent[r.id] = true
				r.tries++
				select {
				case writes <- r:
				default:
				}
			}
		}
		waits := len(w.open) > 0
		w.mu.Unlock()
		if time.Since(time.Unix(0, last.Load())) > quiet {
			if waits {
				w.closed.Add(1)
				return any.Load()
			}
			event()
		}
		select {
		case <-ctx.Done():
			return true
		case <-gone:
			return any.Load()
		case <-w.kick:
		case <-tick.C:
		}
	}
}

// throughTun is that the user connects as an application does, through the client's tunnel device
// (-tun), and not through its SOCKS5.
var throughTun bool

// dialTo connects to a place through the client.
func dialTo(cl *space, addr string, port uint16, within time.Duration) (net.Conn, error) {
	var c net.Conn
	if throughTun {
		till := time.Now().Add(within)
		err := cl.in(func() (err error) {
			c, err = net.DialTimeout("tcp4", netip.AddrPortFrom(netip.MustParseAddr(addr), port).String(), within)
			return err
		})
		if err == nil {
			c.SetDeadline(till)
		}
		return c, err
	}
	err := cl.in(func() (err error) {
		c, err = net.DialTimeout("tcp4", "127.0.0.1:1080", time.Second)
		return err
	})
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(within))
	a := netip.MustParseAddr(addr).As4()
	req := append([]byte{5, 1, 0, 5, 1, 0, 1}, a[:]...)
	req = binary.BigEndian.AppendUint16(req, port)
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	var res [12]byte
	if _, err := io.ReadFull(c, res[:]); err != nil {
		c.Close()
		return nil, err
	}
	if res[3] != 0 {
		c.Close()
		return nil, errors.New("refused")
	}
	return c, nil
}

// chatting is what a run of the chat came to.
type chatting struct {
	Name     string    `json:"name"`
	Seconds  float64   `json:"seconds"`
	Messages int       `json:"messages"`
	InTime   int       `json:"in_time"`
	Waits    []float64 `json:"waits"` // -1, not answered
	Files    int       `json:"files"`
	Programs int       `json:"programs"`
	Worked   int       `json:"worked"`
	Took     []float64 `json:"took"` // the programs that worked
	DownKB   float64   `json:"down_kb_s"`
	Parts    int       `json:"parts"`
	Photos   int       `json:"photos"`
	UpKB     float64   `json:"up_kb_s"` // what came to the chat's server, all it was sent
	Closed   int64     `json:"closed"`
}

// chats has the user chat for the time there is, beside what is named: downloads, photo, or
// nothing.
func (u *user) chats(ctx context.Context, o *options) {
	throughTun = o.tun
	began := time.Now()
	u.cl.in(func() error { return nil })
	words, files := &chatWire{cl: u.cl, kick: make(chan struct{}, 1)}, &chatWire{cl: u.cl, files: true, kick: make(chan struct{}, 1)}
	go words.run(ctx)
	go files.run(ctx)
	out := chatting{Name: o.name, Seconds: o.lasts.Seconds()}
	var mu sync.Mutex
	var said []*request
	var all sync.WaitGroup

	all.Go(func() { // messages
		tick := time.NewTicker(chatEvery)
		defer tick.Stop()
		for {
			if left := o.lasts - time.Since(began); left < chatInTime {
				return
			}
			said = append(said, words.ask(chatSize))
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	})
	all.Go(func() { // files
		select {
		case <-ctx.Done():
			return
		case <-time.After(chatEvery / 2):
		}
		for {
			at := time.Now()
			r := files.ask(fileSize)
			select {
			case <-ctx.Done():
				return
			case <-r.done:
				mu.Lock()
				out.Files++
				mu.Unlock()
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Until(at.Add(fileEvery))):
			}
		}
	})
	for i := range programs {
		all.Go(func() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(i+1) * programEach / (programs + 1)):
			}
			for ctx.Err() == nil {
				if o.lasts-time.Since(began) < programTill {
					return
				}
				at := time.Now()
				ok := u.program(at.Add(programTill))
				mu.Lock()
				if out.Programs++; ok {
					out.Worked++
					out.Took = append(out.Took, time.Since(at).Seconds())
				}
				mu.Unlock()
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Until(at.Add(programEach))):
				}
			}
		})
	}
	var down atomic.Int64
	switch o.chat {
	case "downloads":
		for range 2 {
			go u.downloads(ctx, &down)
		}
	case "photo":
		for range 4 {
			go func() {}()
		}
		all.Go(func() {
			wires := make([]*chatWire, len(photoParts))
			for i := range wires {
				wires[i] = &chatWire{cl: u.cl, files: true, kick: make(chan struct{}, 1)}
				go wires[i].run(ctx)
			}
			for {
				var asked []*request
				for i, n := range photoParts {
					asked = append(asked, wires[i].ask(n))
				}
				for _, r := range asked {
					select {
					case <-ctx.Done():
						for _, r := range asked {
							select {
							case <-r.done:
								mu.Lock()
								out.Parts++
								mu.Unlock()
							default:
							}
						}
						return
					case <-r.done:
					}
				}
				mu.Lock()
				out.Photos++
				out.Parts += len(asked)
				mu.Unlock()
			}
		})
	}
	<-ctx.Done()
	all.Wait()
	for _, r := range said {
		out.Messages++
		select {
		case <-r.done:
			out.Waits = append(out.Waits, r.took.Seconds())
			if r.took <= chatInTime {
				out.InTime++
			}
		default:
			out.Waits = append(out.Waits, -1)
		}
	}
	out.DownKB, out.UpKB = float64(down.Load())/1000/o.lasts.Seconds(), float64(chatCame.Load())/1000/o.lasts.Seconds()
	out.Closed = words.closed.Load() + files.closed.Load()
	u.mu.Lock()
	u.chatted = &out
	u.mu.Unlock()
}

// program is another app that connects, and asks for something as over TLS.
func (u *user) program(till time.Time) bool {
	c, err := dialTo(u.cl, otherAddr, 443, time.Until(till))
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(till)
	c.Write(make([]byte, 517))
	if _, err := io.ReadFull(c, make([]byte, 3000)); err != nil {
		return false
	}
	c.Write(make([]byte, 380))
	_, err = io.ReadFull(c, make([]byte, 2000))
	return err == nil
}

// downloads downloads on and on.
func (u *user) downloads(ctx context.Context, sum *atomic.Int64) {
	for ctx.Err() == nil {
		c, err := dialTo(u.cl, siteAddr, 80, 60*time.Second)
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		c.SetDeadline(time.Time{})
		stop := context.AfterFunc(ctx, func() { c.Close() })
		fmt.Fprintf(c, "GET /%d HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n", int64(1e9))
		if res, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil {
			b := make([]byte, 16<<10)
			for {
				n, err := res.Body.Read(b)
				sum.Add(int64(n))
				if err != nil {
					break
				}
			}
		}
		stop()
		c.Close()
	}
}

func (o *options) chatTold(u *user) {
	u.mu.Lock()
	c := u.chatted
	u.mu.Unlock()
	if c == nil {
		return
	}
	waits := []string{}
	var took []float64
	for _, w := range c.Waits {
		if w < 0 {
			waits = append(waits, "never")
			took = append(took, 999)
		} else {
			waits = append(waits, fmt.Sprintf("%.1f", w))
			took = append(took, w)
		}
	}
	slices.Sort(took)
	mid := 0.0
	if len(took) > 0 {
		mid = took[len(took)/2]
	}
	fmt.Printf("%-34s chat: %d of %d in 5 s, mid %.1f s; files %d; programs %d of %d; down %.1f KB/s; photos %d, parts %d, up %.2f KB/s; closed for quiet %d; waits %s\n", o.name, c.InTime, c.Messages, mid, c.Files, c.Worked, c.Programs, c.DownKB, c.Photos, c.Parts, c.UpKB, c.Closed, strings.Join(waits, " "))
	if o.results != "" {
		b, _ := json.Marshal(c)
		if f, err := os.OpenFile(o.results, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			f.Write(append(b, '\n'))
			f.Close()
		}
	}
}
