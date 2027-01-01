// SPDX-License-Identifier: AGPL-3.0-or-later

package ingress

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/netstack"
	"github.com/iprodev/novracore/internal/quicinitial"
	"github.com/iprodev/novracore/internal/quicinitial/initialtest"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// world is the dialer of a test: every destination echoes, except the
// ones that refuse, and what was asked for is remembered.
type world struct {
	names   bool
	speaks  bool // a rule for what is spoken, and none for a name
	mu      sync.Mutex
	streams []string // "dst name"
	packets []string
	refused map[string]bool
	nowhere map[string]bool // datagrams to it go nowhere
	blocked map[string]bool // names whose datagrams are refused
	quiet   bool            // and nothing said of it
	silent  bool            // no datagram is sent back
	last    *echoSocket
	sockets []*echoSocket // all of them
}

func (w *world) RefusesPacket(dst transport.Address) bool { return w.nowhere[dst.String()] }

func (w *world) Sniffs() bool { return w.names || w.speaks }

func (w *world) Names() bool { return w.names }

func (w *world) NameOnly(transport.Address) bool { return false }

// spoke writes what an application was seen to speak, if anything.
func spoke(seen Seen) string {
	if seen.Protocol == "" {
		return ""
	}
	return " (" + seen.Protocol + ")"
}

func (w *world) DialStream(_ context.Context, dst transport.Address, seen Seen) (net.Conn, error) {
	w.mu.Lock()
	w.streams = append(w.streams, dst.String()+" "+seen.Name+spoke(seen))
	refused := w.refused[dst.String()]
	w.mu.Unlock()
	if refused {
		return nil, &transport.DialError{Code: transport.DialConnectionRefused, Err: errors.New("refused")}
	}
	near, far := net.Pipe()
	go func() {
		defer far.Close()
		io.Copy(far, far)
	}()
	return near, nil
}

func (w *world) DialPacket(_ context.Context, dst transport.Address, seen Seen) (net.PacketConn, error) {
	w.mu.Lock()
	asked := dst.String()
	if seen.Name != "" {
		asked += " " + seen.Name
	}
	if seen.GoesOn {
		asked += " goes on"
	}
	w.packets = append(w.packets, asked+spoke(seen))
	refused, blocked := w.refused[dst.String()], w.blocked[seen.Name]
	w.mu.Unlock()
	if refused {
		return nil, errors.New("no datagrams")
	}
	if blocked {
		return nil, &Refused{Err: errors.New("blocked"), Quiet: w.quiet}
	}
	socket := &echoSocket{back: make(chan []byte, 16), done: make(chan struct{}), silent: w.silent}
	w.mu.Lock()
	w.last, w.sockets = socket, append(w.sockets, socket)
	w.mu.Unlock()
	return socket, nil
}

// socket returns the last datagram socket that was opened.
func (w *world) socket() *echoSocket {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last
}

func (w *world) asked() (streams, packets []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.streams...), append([]string(nil), w.packets...)
}

// echoSocket is a datagram socket whose other end sends back what it gets.
type echoSocket struct {
	back   chan []byte
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	dl     time.Time
	silent bool // it does not
}

func (e *echoSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	if e.silent {
		return len(p), nil
	}
	select {
	case e.back <- append([]byte("re:"), p...):
	default:
	}
	return len(p), nil
}

func (e *echoSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	e.mu.Lock()
	dl := e.dl
	e.mu.Unlock()
	var timeout <-chan time.Time
	if !dl.IsZero() {
		timer := time.NewTimer(time.Until(dl))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case b := <-e.back:
		return copy(p, b), nil, nil
	case <-e.done:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, context.DeadlineExceeded
	}
}

func (e *echoSocket) Close() error                     { e.once.Do(func() { close(e.done) }); return nil }
func (e *echoSocket) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (e *echoSocket) SetDeadline(t time.Time) error    { return e.SetReadDeadline(t) }
func (e *echoSocket) SetWriteDeadline(time.Time) error { return nil }
func (e *echoSocket) SetReadDeadline(t time.Time) error {
	e.mu.Lock()
	e.dl = t
	e.mu.Unlock()
	return nil
}

// answers is a resolver that answers with the query itself, marked as
// having come over UDP or TCP.
type answers struct{}

func (answers) Exchange(_ context.Context, query []byte, udp bool) []byte {
	if len(query) == 0 || query[0] == 0xff {
		return nil // what gets no answer
	}
	mark := byte('T')
	if udp {
		mark = 'U'
	}
	return append([]byte{mark}, query...)
}

// started returns applications whose traffic goes into an ingress with the
// dialer and resolver given.
func started(t *testing.T, w *world, r Resolver) *testpeer.Apps {
	t.Helper()
	apps, err := testpeer.NewApps()
	if err != nil {
		t.Fatal(err)
	}
	in, err := Start(apps.Device(), w, r, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	return apps
}

func echoes(t *testing.T, conn net.Conn, size int) {
	t.Helper()
	sent := make([]byte, size)
	rand.Read(sent)
	go conn.Write(sent)
	got := make([]byte, size)
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, sent) {
		t.Fatalf("the echo of %d bytes: %v", size, err)
	}
}

// Without rules that ask for names, a connection is joined to a stream to
// the address the application dialled, and a destination that refuses is
// refused to the application.
func TestStreamsByAddress(t *testing.T) {
	w := &world{refused: map[string]bool{"203.0.113.9:25": true, "203.0.113.9:81": true}}
	apps := started(t, w, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for _, dst := range []string{"198.51.100.7:443", "[2001:db8::7]:8443"} {
		conn, err := apps.DialContext(ctx, "tcp", dst)
		if err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
		echoes(t, conn, 200<<10)
		conn.Close()
	}
	for _, dst := range []string{"203.0.113.9:25", "203.0.113.9:81"} {
		start := time.Now()
		if conn, err := apps.DialContext(ctx, "tcp", dst); err == nil {
			conn.Close()
			t.Errorf("%s: connected", dst)
		} else if time.Since(start) > 3*time.Second {
			t.Errorf("%s: refused only after %v", dst, time.Since(start))
		}
	}
	// Port 53 is a port like another when there is no resolver.
	conn, err := apps.DialContext(ctx, "tcp", "198.51.100.53:53")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, conn, 100)
	conn.Close()

	streams, _ := w.asked()
	want := []string{"198.51.100.7:443 ", "[2001:db8::7]:8443 ", "203.0.113.9:25 ", "203.0.113.9:81 ", "198.51.100.53:53 "}
	if len(streams) != len(want) {
		t.Fatalf("asked for: %q", streams)
	}
	for i := range want {
		if streams[i] != want[i] {
			t.Errorf("stream %d: %q, want %q", i, streams[i], want[i])
		}
	}
}

// While there is no connection all that was not reached is one line of the log, by name where
// that is known, with how often each port was asked for; and each has its own otherwise.
func TestNotReachedWhileNotConnected(t *testing.T) {
	var mu sync.Mutex
	var text bytes.Buffer
	log := slog.New(slog.NewTextHandler(writes(func(p []byte) { mu.Lock(); defer mu.Unlock(); text.Write(p) }), &slog.HandlerOptions{Level: slog.LevelDebug}))
	says := func() string { mu.Lock(); defer mu.Unlock(); return text.String() }
	var on atomic.Bool
	unmet := logsum.NewUnmet(func() bool { return !on.Load() }, log, slog.LevelDebug, "not connected", time.Hour)
	in := &Ingress{log: log, unmet: unmet, unreached: logsum.New(log, slog.LevelDebug, "a destination was not reached", logEvery)}
	to := func(udp bool, addr, name string) {
		dst, err := transport.ParseAddress(addr)
		if err != nil {
			t.Fatal(err)
		}
		in.notReached(udp, dst, name, errors.New("not connected"))
	}
	for range 3 {
		to(false, "203.0.113.9:443", "a.example")
		to(false, "203.0.113.10:443", "a.example")
		to(true, "203.0.113.9:443", "")
		to(false, "203.0.113.9:5222", "")
	}
	unmet.Say()
	if s := says(); strings.Count(s, "\n") != 1 || !strings.Contains(s, `msg="not connected" names=0 destinations=3 ports="443 (6), 443 over UDP (3), 5222 (3)"`) {
		t.Errorf("the log says:\n%s", s)
	}
	on.Store(true)
	to(false, "203.0.113.9:443", "a.example")
	to(true, "203.0.113.9:443", "")
	to(false, "203.0.113.9:5222", "")
	for _, line := range []string{`not reached" dst=203.0.113.9:443 name=a.example err=`, `not reached" network=udp dst=203.0.113.9:443 name="" err=`, `not reached" dst=203.0.113.9:5222 err=`} {
		if !strings.Contains(says(), line) {
			t.Errorf("not in the log: %s\n%s", line, says())
		}
	}
}

type writes func([]byte)

func (w writes) Write(p []byte) (int, error) { w(p); return len(p), nil }

// With rules that ask for names, the name is read from what the
// application sends first, and what was read is sent on.
func TestStreamsByName(t *testing.T) {
	w := &world{names: true, refused: map[string]bool{"203.0.113.9:443": true}}
	apps := started(t, w, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// A TLS client: its ClientHello names the server, and comes back
	// whole from the echo, which the client takes for a broken server.
	conn, err := apps.DialContext(ctx, "tcp", "198.51.100.7:443")
	if err != nil {
		t.Fatal(err)
	}
	client := tls.Client(conn, &tls.Config{ServerName: "www.example.ir"})
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := client.Handshake(); err == nil {
		t.Error("a handshake with an echo succeeded")
	}
	conn.Close()

	// An HTTP client.
	conn, err = apps.DialContext(ctx, "tcp", "198.51.100.8:80")
	if err != nil {
		t.Fatal(err)
	}
	request := "GET / HTTP/1.1\r\nHost: plain.example.ir\r\n\r\n"
	conn.Write([]byte(request))
	got := make([]byte, len(request))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != request {
		t.Errorf("the request came back as %q: %v", got, err)
	}
	echoes(t, conn, 100<<10) // and the connection carries on
	conn.Close()

	// An application that waits for the other side: after a moment it
	// is taken to have no name, and joined all the same.
	conn, err = apps.DialContext(ctx, "tcp", "198.51.100.9:5222")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(sniffTime + 200*time.Millisecond)
	echoes(t, conn, 1000)
	conn.Close()

	// What is neither TLS nor HTTP is sent on as it is, at once.
	conn, err = apps.DialContext(ctx, "tcp", "198.51.100.10:9000")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	conn.Write([]byte{0, 1, 2, 3})
	got = make([]byte, 4)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, []byte{0, 1, 2, 3}) || time.Since(start) > sniffTime {
		t.Errorf("four bytes that name nothing: %v, %v, after %v", got, err, time.Since(start))
	}
	conn.Close()

	// On a port where the server speaks first nothing is waited for.
	conn, err = apps.DialContext(ctx, "tcp", "198.51.100.11:22")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, conn, 10)
	conn.Close()

	// A destination that refuses: the connection was taken already, to
	// read the name, and is closed.
	conn, err = apps.DialContext(ctx, "tcp", "203.0.113.9:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("GET / HTTP/1.1\r\nHost: refused.example\r\n\r\n"))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := conn.Read(make([]byte, 10)); err == nil || n != 0 {
		t.Errorf("a destination that refused answered %d bytes: %v", n, err)
	}
	conn.Close()

	streams, _ := w.asked()
	want := []string{
		"198.51.100.7:443 www.example.ir (tls)", "198.51.100.8:80 plain.example.ir (http)", "198.51.100.9:5222 ",
		"198.51.100.10:9000 ", "198.51.100.11:22 ", "203.0.113.9:443 refused.example (http)",
	}
	if len(streams) != len(want) {
		t.Fatalf("asked for: %q", streams)
	}
	for i := range want {
		if streams[i] != want[i] {
			t.Errorf("stream %d: %q, want %q", i, streams[i], want[i])
		}
	}
}

func TestDatagrams(t *testing.T) {
	w := &world{refused: map[string]bool{"203.0.113.9:443": true}}
	apps := started(t, w, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for _, dst := range []string{"198.51.100.7:443", "[2001:db8::7]:3478", "198.51.100.53:53"} {
		conn, err := apps.DialContext(ctx, "udp", dst)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		for _, text := range []string{"one", "two"} {
			conn.Write([]byte(text))
			buf := make([]byte, 100)
			if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "re:"+text {
				t.Fatalf("%s: %q came back as %q: %v", dst, text, buf[:n], err)
			}
		}
		conn.Close()
	}
	// A destination that cannot be reached: the datagrams are lost, as
	// datagrams are.
	conn, err := apps.DialContext(ctx, "udp", "203.0.113.9:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("lost"))
	conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := conn.Read(make([]byte, 10)); err == nil {
		t.Errorf("%d bytes came back from nowhere", n)
	}
	conn.Close()
	if _, packets := w.asked(); len(packets) != 4 || packets[0] != "198.51.100.7:443" || packets[1] != "[2001:db8::7]:3478" || packets[2] != "198.51.100.53:53" {
		t.Errorf("flows asked for: %q", packets)
	}
}

// A flow of datagrams lives while they pass, whichever way they do, and ends when
// none has for a while.
func TestFlowsEndWhenQuiet(t *testing.T) {
	const idle = 300 * time.Millisecond
	for name, talk := range map[string]func(app net.Conn, far *echoSocket){
		"the application talks": func(app net.Conn, _ *echoSocket) { app.Write([]byte("on")) },
		"the far side talks":    func(_ net.Conn, far *echoSocket) { far.back <- []byte("on") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := &world{silent: true}
			apps, err := testpeer.NewApps()
			if err != nil {
				t.Fatal(err)
			}
			in, err := Start(apps.Device(), w, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			in.idle = idle
			conn, err := apps.DialContext(context.Background(), "udp", "198.51.100.7:443")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.Write([]byte("first"))
			var far *echoSocket
			for far == nil {
				time.Sleep(5 * time.Millisecond)
				far = w.socket()
			}
			for range 20 { // three times as long as it may be quiet
				talk(conn, far)
				select {
				case <-far.done:
					t.Fatal("the flow ended while datagrams passed")
				case <-time.After(50 * time.Millisecond):
				}
			}
			start := time.Now()
			select {
			case <-far.done:
				if quiet := time.Since(start); quiet < idle/2 {
					t.Errorf("the flow ended after %v of silence", quiet)
				}
			case <-time.After(10 * idle):
				t.Error("the flow did not end")
			}
			if n := in.flows.now(); n > 1 {
				t.Errorf("%d flows", n)
			}
		})
	}
}

// now is how many flows there are.
func (f *flows) now() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.all)
}

// Applications ask for nearly every name from a port of its own, dozens for a page. Those that were
// answered are over soon, and however many there are they take no room from other flows: they were kept
// for half a minute, and of pages opened one after another some found no room.
func TestNamesTakeNoRoomFromOtherFlows(t *testing.T) {
	w := &world{}
	apps, err := testpeer.NewApps()
	if err != nil {
		t.Fatal(err)
	}
	in, err := Start(apps.Device(), w, answers{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	ask := func(dst, what, want string) error {
		conn, err := apps.DialContext(context.Background(), "udp", dst)
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.Write([]byte(what))
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 100)
		if n, err := conn.Read(buf); err != nil || string(buf[:n]) != want {
			return fmt.Errorf("%s answered %q with %q, %v", dst, what, buf[:n], err)
		}
		return nil
	}
	var all sync.WaitGroup
	failed := make(chan error, 64)
	for first := range cap(failed) {
		all.Go(func() {
			for i := first; i < 3*maxAsking; i += cap(failed) {
				name := fmt.Sprintf("name %d", i)
				if err := ask("192.0.2.53:53", name, "U"+name); err != nil {
					failed <- err
					return
				}
			}
		})
	}
	all.Wait()
	select {
	case err := <-failed:
		t.Fatal(err)
	default:
	}
	if err := ask("198.51.100.7:443", "hello", "re:hello"); err != nil {
		t.Errorf("after %d names: %v", 3*maxAsking, err)
	}
	for start := time.Now(); in.asking.now() > 0; time.Sleep(20 * time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			t.Fatalf("%d flows that asked for names are there %v after the last", in.asking.now(), 5*time.Second)
		}
	}
}

// A flow that asks for names is there for as long as one of them has no answer.
func TestASlowNameIsAnswered(t *testing.T) {
	apps := started(t, &world{}, slowly(2*dnsOver+dnsOver/2))
	conn, err := apps.DialContext(context.Background(), "udp", "192.0.2.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("name"))
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 100)
	if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "Uname" {
		t.Errorf("%q, %v", buf[:n], err)
	}
}

// slowly is a resolver like answers that takes so long.
type slowly time.Duration

func (s slowly) Exchange(ctx context.Context, query []byte, udp bool) []byte {
	time.Sleep(time.Duration(s))
	return answers{}.Exchange(ctx, query, udp)
}

// Where there are as many flows as there may be, a new one takes the place of the one that was quiet
// for longest, and not of one in use. It went nowhere before, without a word.
func TestTheQuietestFlowMakesRoom(t *testing.T) {
	w := &world{}
	apps := started(t, w, nil)
	open := func(i int) net.Conn {
		t.Helper()
		conn, err := apps.DialContext(context.Background(), "udp", netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, 7}), uint16(10000+i)).String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	says := func(conn net.Conn, which string) {
		t.Helper()
		conn.Write([]byte("hello"))
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 100)
		if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "re:hello" {
			t.Fatalf("%s: %q, %v", which, buf[:n], err)
		}
	}
	used := open(0)
	says(used, "the first flow")
	const more = 100
	for i := range maxFlows + more {
		says(open(1+i), fmt.Sprintf("flow %d", 2+i))
		if i%50 == 0 {
			says(used, "the flow in use")
		}
	}
	says(used, "the flow in use")
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.sockets) != 1+maxFlows+more {
		t.Fatalf("%d sockets were opened, want one for each of %d flows", len(w.sockets), 1+maxFlows+more)
	}
	closed := func(i int) bool {
		select {
		case <-w.sockets[i].done:
			return true
		case <-time.After(time.Second):
			return false
		}
	}
	if !closed(1) || !closed(1+more) {
		t.Error("the quietest were not closed")
	}
	if closed(0) {
		t.Error("the one in use was closed")
	}
}

// phone is a device as a phone's is: it hands over the packets that are waiting,
// and takes packets of TCP over its MTU.
type phone struct {
	*testpeer.AppsDevice
	packets chan []byte
	largest atomic.Int64
}

func (p *phone) ReadPackets(bufs [][]byte) (int, error) {
	packet, ok := <-p.packets
	if !ok {
		return 0, net.ErrClosed
	}
	n := 0
	for {
		bufs[n] = bufs[n][:copy(bufs[n][:cap(bufs[n])], packet)]
		if n++; n == len(bufs) || len(p.packets) == 0 {
			return n, nil
		}
		if packet, ok = <-p.packets; !ok {
			return n, nil
		}
	}
}

func (p *phone) LargestPacket() int { return 9000 }

func (p *phone) WritePacket(b []byte) error {
	if size := int64(len(b)); size > p.largest.Load() {
		p.largest.Store(size)
	}
	return p.AppsDevice.WritePacket(b)
}

// With a device like a phone's, everything is carried as with any other.
func TestAPhonesDevice(t *testing.T) {
	apps, err := testpeer.NewApps()
	if err != nil {
		t.Fatal(err)
	}
	dev := &phone{AppsDevice: apps.Device(), packets: make(chan []byte, 256)}
	go func() {
		defer close(dev.packets)
		for buf := make([]byte, dev.MTU()); ; {
			n, err := dev.ReadPacket(buf)
			if err != nil {
				return
			}
			dev.packets <- bytes.Clone(buf[:n])
		}
	}()
	in, err := Start(dev, &world{}, answers{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	for _, dst := range []string{"198.51.100.7:443", "[2001:db8::7]:443"} {
		conn, err := apps.DialContext(context.Background(), "tcp", dst)
		if err != nil {
			t.Fatal(err)
		}
		echoes(t, conn, 1<<20)
		conn.Close()
		if conn, err = apps.DialContext(context.Background(), "udp", dst); err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		conn.Write([]byte("hello"))
		buf := make([]byte, 100)
		if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "re:hello" {
			t.Errorf("%s: a datagram came back as %q: %v", dst, buf[:n], err)
		}
		conn.Close()
	}
	if largest := int(dev.largest.Load()); largest <= dev.MTU() || largest > dev.LargestPacket() {
		t.Errorf("the largest packet written was of %d bytes", largest)
	}
}

// With rules that ask what applications speak, the first datagram of a
// flow is looked at, and sent on first.
func TestDatagramsSniffed(t *testing.T) {
	w := &world{names: true}
	apps := started(t, w, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	quic := make([]byte, 1200)
	quic[0] = 0xc3
	binary.BigEndian.PutUint32(quic[1:], 1)
	quic[5] = 8
	for dst, first := range map[string][]byte{"198.51.100.7:443": quic, "198.51.100.8:3478": {0, 1, 0, 0}} {
		conn, err := apps.DialContext(ctx, "udp", dst)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		for _, d := range [][]byte{first, []byte("two")} {
			conn.Write(d)
			buf := make([]byte, 2000)
			if n, err := conn.Read(buf); err != nil || !bytes.Equal(buf[:n], append([]byte("re:"), d...)) {
				t.Fatalf("%s: %d bytes came back as %d: %v", dst, len(d), n, err)
			}
		}
		conn.Close()
	}
	_, packets := w.asked()
	slices.Sort(packets)
	if !slices.Equal(packets, []string{"198.51.100.7:443 (quic)", "198.51.100.8:3478"}) {
		t.Errorf("flows asked for: %q", packets)
	}
}

// hello returns the datagrams a browser begins a QUIC connection to name with: its
// ClientHello in two, cut in the middle of the name, its end first, and data after it that
// nobody on the way can read.
func hello(name string) [][]byte {
	h := initialtest.Hello(name, true)
	at := bytes.Index(h, []byte(name)) + len(name)/2
	c := &initialtest.Client{Version: quicinitial.Version1, DCID: []byte{1, 2, 3, 4, 5, 6, 7, 8}}
	return [][]byte{c.Initial(1250, initialtest.Crypto(at, h[at:at+700])), c.Initial(1250, initialtest.Crypto(at+700, h[at+700:]), initialtest.Crypto(0, h[:at])), c.ZeroRTT(1200)}
}

// The name a QUIC client wants is read from as many of its first datagrams as have it, and
// all go on in their order. What gives none is waited for no longer than said, what is no
// QUIC not at all, and without a rule for a name nothing is.
func TestDatagramsByName(t *testing.T) {
	two := hello("www.example.com")
	goesOn := append([]byte{0x55}, make([]byte, 1199)...)
	for what, tc := range map[string]struct {
		w     *world
		sent  [][]byte
		asked string
		waits bool
	}{
		"QUIC":                      {&world{names: true}, two, "198.51.100.7:443 www.example.com (quic)", false},
		"half of its name":          {&world{names: true}, two[:1], "198.51.100.7:443 (quic)", true},
		"no rule for a name":        {&world{speaks: true}, two, "198.51.100.7:443 (quic)", false},
		"a connection that goes on": {&world{names: true}, [][]byte{goesOn, goesOn}, "198.51.100.7:443 goes on", false},
		"a game":                    {&world{names: true}, [][]byte{{0xff, 1}, {0xff, 2}, {0xff, 3}}, "198.51.100.7:443", false},
	} {
		apps := started(t, tc.w, nil)
		conn, err := apps.DialContext(context.Background(), "udp", "198.51.100.7:443")
		if err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		for _, d := range tc.sent {
			conn.Write(d)
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 2000)
		for i, d := range tc.sent {
			if n, err := conn.Read(buf); err != nil || !bytes.Equal(buf[:n], append([]byte("re:"), d...)) {
				t.Fatalf("%s: the %dth did not go on in its turn: %v", what, i, err)
			}
			if i == 0 {
				if took := time.Since(began); tc.waits != (took > sniffTime*9/10) || took > sniffTime*3/2 {
					t.Errorf("%s: the first went on after %v", what, took)
				}
			}
		}
		conn.Close()
		if _, packets := tc.w.asked(); !slices.Equal(packets, []string{tc.asked}) {
			t.Errorf("%s: asked for %q, want %q", what, packets, tc.asked)
		}
	}
}

// A flow of QUIC to a name that is refused stays refused for a while, and its application is
// told with every datagram, the first one too: it goes on to TCP at once, and no later
// datagram gets through for want of the name. Then it may begin anew; another flow to the
// same address is not touched.
func TestARefusedNameOverQUIC(t *testing.T) {
	w := &world{names: true, blocked: map[string]bool{"blocked.example.com": true}}
	apps, err := testpeer.NewApps()
	if err != nil {
		t.Fatal(err)
	}
	in, err := Start(apps.Device(), w, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	in.refuseFor = 700 * time.Millisecond
	open := func(dst string) net.Conn {
		t.Helper()
		conn, err := apps.DialContext(context.Background(), "udp", dst)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	told := func(what string, conn net.Conn) {
		t.Helper()
		// Word of it does not wake who is reading: it is there for the next read.
		began := time.Now()
		for {
			conn.SetReadDeadline(time.Now().Add(5 * time.Millisecond))
			n, err := conn.Read(make([]byte, 2000))
			if err != nil && strings.Contains(err.Error(), "refused") {
				return
			}
			if err == nil || time.Since(began) > time.Second {
				t.Errorf("%s: %d bytes, %v after %v; want to be told that it is refused", what, n, err, time.Since(began))
				return
			}
		}
	}
	for _, dst := range []string{"198.51.100.7:443", "[2001:db8::7]:443"} {
		w.mu.Lock()
		w.packets = nil
		w.mu.Unlock()
		sent := hello("blocked.example.com")
		conn := open(dst)
		conn.Write(sent[0])
		conn.Write(sent[1])
		told(dst+", at first", conn)
		refusedAt := time.Now()
		for i := range 5 { // what it sends again: a part of the name alone
			conn.Write(sent[i%3])
			told(dst+", again", conn)
		}
		other := open(dst)
		other.Write([]byte{0xff, 1})
		other.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, err := other.Read(make([]byte, 100)); err != nil || n != 5 {
			t.Errorf("%s: another flow: %d bytes, %v", dst, n, err)
		}
		if _, packets := w.asked(); !slices.Equal(packets, []string{dst + " blocked.example.com (quic)", dst}) {
			t.Errorf("%s: asked for %q", dst, packets)
		}
		time.Sleep(time.Until(refusedAt.Add(800 * time.Millisecond)))
		conn.Write([]byte{0xff, 2})
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, err := conn.Read(make([]byte, 100)); err != nil || n != 5 {
			t.Errorf("%s: after a while: %d bytes, %v", dst, n, err)
		}
	}
}

// One that is refused quietly hears nothing, whatever it sends, and may begin anew after
// a while.
func TestAFlowRefusedQuietly(t *testing.T) {
	w := &world{names: true, blocked: map[string]bool{"blocked.example.com": true}, quiet: true}
	apps, err := testpeer.NewApps()
	if err != nil {
		t.Fatal(err)
	}
	in, err := Start(apps.Device(), w, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	in.refuseFor = 500 * time.Millisecond
	conn, err := apps.DialContext(context.Background(), "udp", "198.51.100.7:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i, d := range append(hello("blocked.example.com"), []byte{0xff, 1}, []byte{0xff, 2}) {
		conn.Write(d)
		conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if n, err := conn.Read(make([]byte, 2000)); !isTimeout(err) {
			t.Errorf("after %d datagrams: %d bytes, %v; want to hear nothing", i+1, n, err)
		}
	}
	time.Sleep(500 * time.Millisecond)
	conn.Write([]byte{0xff, 3})
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := conn.Read(make([]byte, 100)); err != nil || n != 5 {
		t.Errorf("after a while: %d bytes, %v", n, err)
	}
	if _, packets := w.asked(); !slices.Equal(packets, []string{"198.51.100.7:443 blocked.example.com (quic)", "198.51.100.7:443"}) {
		t.Errorf("asked for %q", packets)
	}
}

// How many flows are refused has a bound, and those that are over make room.
func TestRefusedFlowsHaveABound(t *testing.T) {
	in := &Ingress{refuseFor: time.Minute} // so many take a while on a machine that does much else
	flow := func(i int) netstack.Flow {
		return netstack.Flow{Src: netip.AddrPortFrom(netip.MustParseAddr("10.9.0.2"), uint16(i)), Dst: netip.MustParseAddrPort("198.51.100.7:443")}
	}
	for i := range maxRefused + 100 {
		in.refuse(flow(i))
	}
	if n := len(in.refusedUntil); n != maxRefused {
		t.Errorf("%d are refused, want %d at most", n, maxRefused)
	}
	if in.isRefused(flow(0)) || !in.isRefused(flow(maxRefused+99)) {
		t.Error("the first does not make room for the last")
	}
	// A minute later.
	in.sweptAt = in.sweptAt.Add(-2 * in.refuseFor)
	for f, until := range in.refusedUntil {
		in.refusedUntil[f] = until.Add(-2 * in.refuseFor)
	}
	if in.isRefused(flow(1)) {
		t.Error("one is refused for longer than said")
	}
	in.refuse(flow(maxRefused + 200))
	if n := len(in.refusedUntil); !in.isRefused(flow(maxRefused+200)) || n != 1 {
		t.Errorf("%d are refused, want the last alone", n)
	}
}

// With a resolver, every DNS query is answered here, whomever it was sent
// to, over UDP and over TCP.
func TestDNS(t *testing.T) {
	w := &world{}
	apps := started(t, w, answers{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for _, server := range []string{"198.51.100.53:53", "[2001:db8::53]:53", "192.168.1.1:53"} {
		conn, err := apps.DialContext(ctx, "udp", server)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		for _, q := range []string{"first", "second"} {
			conn.Write([]byte(q))
			buf := make([]byte, 100)
			if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "U"+q {
				t.Fatalf("%s over UDP: %q answered with %q: %v", server, q, buf[:n], err)
			}
		}
		// What gets no answer gets none, and the next query is
		// answered all the same.
		conn.Write([]byte{0xff})
		conn.Write([]byte("third"))
		buf := make([]byte, 100)
		if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "Uthird" {
			t.Fatalf("%s over UDP after a query without answer: %q, %v", server, buf[:n], err)
		}
		conn.Close()

		stream, err := apps.DialContext(ctx, "tcp", server)
		if err != nil {
			t.Fatal(err)
		}
		stream.SetDeadline(time.Now().Add(10 * time.Second))
		// Two queries in one write, as a client that does not wait.
		var out []byte
		for _, q := range []string{"alpha", "beta"} {
			out = binary.BigEndian.AppendUint16(out, uint16(len(q)))
			out = append(out, q...)
		}
		stream.Write(out)
		seen := map[string]bool{}
		for i := 0; i < 2; i++ {
			var size [2]byte
			if _, err := io.ReadFull(stream, size[:]); err != nil {
				t.Fatalf("%s over TCP: %v", server, err)
			}
			answer := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(stream, answer); err != nil {
				t.Fatal(err)
			}
			seen[string(answer)] = true
		}
		if !seen["Talpha"] || !seen["Tbeta"] {
			t.Errorf("%s over TCP: answers %v", server, seen)
		}
		stream.Close()
	}
	// None of it was dialled.
	if streams, packets := w.asked(); len(streams)+len(packets) != 0 {
		t.Errorf("dialled for DNS: %q %q", streams, packets)
	}
	// Other ports are not the resolver's.
	conn, err := apps.DialContext(ctx, "udp", "198.51.100.53:5353")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("mdns"))
	buf := make([]byte, 100)
	if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "re:mdns" {
		t.Errorf("a datagram to another port: %q, %v", buf[:n], err)
	}
	conn.Close()
}

// Closing the ingress ends what is in flight and closes the device.
func TestClose(t *testing.T) {
	w := &world{}
	apps, err := testpeer.NewApps()
	if err != nil {
		t.Fatal(err)
	}
	in, err := Start(apps.Device(), w, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := apps.DialContext(context.Background(), "tcp", "198.51.100.7:443")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, conn, 100)
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("a connection outlived the ingress")
	}
	if _, err := apps.ReadPacket(make([]byte, 1400)); err == nil {
		t.Error("the device was left open")
	}
	in.Close()
}

// The device's own networks are nowhere else: what is sent there, but to
// the resolver's port 53, is refused at once and never asked of the
// tunnel, as Android's private DNS asks the resolver over TLS on 853.
func TestTheDevicesOwnAddresses(t *testing.T) {
	w := &world{}
	apps := started(t, w, answers{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, dst := range []string{"198.18.110.2:853", "198.18.110.1:443", "[fd6e:6f76:7261::2]:853"} {
		start := time.Now()
		if conn, err := apps.DialContext(ctx, "tcp", dst); err == nil {
			conn.Close()
			t.Errorf("%s: connected", dst)
		} else if time.Since(start) > 3*time.Second {
			t.Errorf("%s: refused only after %v", dst, time.Since(start))
		}
	}
	// The resolver still answers on 53.
	conn, err := apps.DialContext(ctx, "udp", "198.18.110.2:53")
	if err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte{1, 2, 3})
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got := make([]byte, 16)
	if n, err := conn.Read(got); err != nil || string(got[:n]) != "U\x01\x02\x03" {
		t.Errorf("the resolver: %q %v", got[:n], err)
	}
	conn.Close()
	// Datagrams to them, and to where the dialer says they go nowhere, are
	// not asked of the tunnel either.
	w.nowhere = map[string]bool{"192.0.2.36:443": true}
	for _, dst := range []string{"198.18.110.2:853", "192.0.2.36:443"} {
		conn, err := apps.DialContext(ctx, "udp", dst)
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte("hello"))
		conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if n, err := conn.Read(got); err == nil {
			t.Errorf("%s: %d bytes came back", dst, n)
		}
		conn.Close()
	}
	if streams, flows := w.asked(); len(streams)+len(flows) != 0 {
		t.Errorf("asked of the tunnel: %q %q", streams, flows)
	}
}
