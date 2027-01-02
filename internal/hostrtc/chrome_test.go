// SPDX-License-Identifier: AGPL-3.0-or-later

package hostrtc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/turn/v4"

	"github.com/iprodev/novracore/internal/rtc"
	"github.com/iprodev/novracore/internal/transport"
)

const testPage = `<!doctype html><script>
%s
%s
const events = new EventSource('/events');
const queue = [];
let busy = false;
const flush = async () => {
  if (busy) return;
  busy = true;
  while (queue.length) {
    const batch = queue.splice(0, queue.length);
    await fetch('/told', {method: 'POST', body: JSON.stringify(batch)});
  }
  busy = false;
};
const port = {postMessage: (s) => { queue.push(s); flush(); }};
events.onmessage = (e) => port.onmessage({data: e.data});
novraRTC(port);
</script>`

func chromePath(t *testing.T) string {
	if p := os.Getenv("NOVRA_CHROME"); p != "" {
		return p
	}
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Skip("no Chrome to test with")
	return ""
}

// pageInChrome runs the page the app's WebView loads in Chrome, as in the
// app: what the app would post to its port goes as server-sent events,
// and what the page posts comes back as POSTs. It returns the app's side.
// Before is a script that runs before the page's, and flags are Chrome's.
func pageInChrome(t *testing.T, before string, flags ...string) *Port {
	t.Helper()
	if testing.Short() {
		t.Skip("starts Chrome")
	}
	chrome := chromePath(t)
	out := make(chan string, 1024)
	host := NewPort(func(m string) error {
		out <- m
		return nil
	})
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, testPage, before, Script()) })
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		f := w.(http.Flusher)
		f.Flush()
		for {
			select {
			case m := <-out:
				fmt.Fprintf(w, "data: %s\n\n", m)
				f.Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	mux.HandleFunc("/told", func(w http.ResponseWriter, r *http.Request) {
		var batch []string
		json.NewDecoder(r.Body).Decode(&batch)
		mu.Lock()
		defer mu.Unlock()
		for _, m := range batch {
			host.Told(m)
		}
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go http.Serve(ln, mux)
	// Chrome may still be writing its profile as it is stopped: removed
	// after, as far as it can be.
	dir, err := os.MkdirTemp("", "chrome")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(chrome, append(flags, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
		"--user-data-dir="+dir, fmt.Sprintf("http://%s/", ln.Addr()))...)
	cmd.Env = append(os.Environ(), "NO_PROXY=*", "no_proxy=*")
	var said bytes.Buffer
	cmd.Stderr = &said
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		os.RemoveAll(dir)
		if t.Failed() {
			t.Logf("Chrome said:\n%s", said.String())
		}
	})
	return host
}

// loopback has Chrome's WebRTC use the loopback interface too.
const loopback = "--allow-loopback-in-peer-connection"

// echoServer is a WebRTC server at an address of this machine that echoes, and its answer.
func echoServer(t *testing.T, at string) string {
	t.Helper()
	cert, err := rtc.NewCertificate(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := rtc.ParseFingerprint(rtc.Fingerprint(cert.Certificate[0]))
	creds := rtc.NewCredentials()
	pc, err := net.ListenPacket("udp4", at+":0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		pc.Close()
	})
	srv := &rtc.Server{Credentials: creds, Certificate: cert, Handle: func(_ context.Context, c net.Conn) {
		defer c.Close()
		io.Copy(c, c)
	}}
	go srv.Serve(ctx, pc)
	return rtc.Answer(creds, fp, netip.MustParseAddrPort(pc.LocalAddr().String()), "")
}

// TestThePageInChrome runs the page the app's WebView loads in Chrome: a
// stream through it goes to a server and back.
func TestThePageInChrome(t *testing.T) {
	answer := echoServer(t, "127.0.0.1")
	var host *Port
	var c net.Conn
	for first := true; c == nil; first = false {
		// Chrome takes its time to begin where much else goes on; and now and then its own part for
		// the network ends as it does, and the page is never read.
		host = pageInChrome(t, "", loopback)
		dctx, dcancel := context.WithTimeout(context.Background(), 90*time.Second)
		var err error
		c, err = host.Bridge.Dial(dctx, answer, "")
		dcancel()
		switch {
		case err != nil && first:
			t.Logf("once more: %v", err)
		case err != nil:
			t.Fatal(err)
		}
	}
	defer c.Close()
	data := make([]byte, 4<<20)
	rand.Read(data)
	go c.Write(data)
	c.SetReadDeadline(time.Now().Add(60 * time.Second))
	got := make([]byte, len(data))
	start := time.Now()
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("what came back is not what went")
	}
	t.Logf("4 MiB there and back in %v", time.Since(start))

	// When the page is gone, so is every channel it had.
	host.Bridge.Gone("gone")
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("a channel was read from after the page was gone")
	}
}

// echoes has a few bytes go to an echoServer over conn and back, and closes it.
func echoes(t *testing.T, conn net.Conn) {
	t.Helper()
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("there and back")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 14)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "there and back" {
		t.Fatalf("%q, %v", got, err)
	}
}

// relayOn is a TURN relay on 127.0.0.1 that tells its relays at told, and
// RTCIceServers for it, with the right credentials or not.
func relayOn(t *testing.T, told net.IP, right bool) string {
	t.Helper()
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := turn.NewServer(turn.ServerConfig{
		Realm:       "novra",
		AuthHandler: turn.LongTermTURNRESTAuthHandler("a-shared-secret", nil),
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn:            raw,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{RelayAddress: told, Address: "127.0.0.1"},
			PermissionHandler:     func(_ net.Addr, peer net.IP) bool { return peer.IsLoopback() },
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	user, pass, err := turn.GenerateLongTermTURNRESTCredentials("a-shared-secret", "novra", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !right {
		pass = "not-the-credential"
	}
	b, _ := json.Marshal([]map[string]any{{"urls": []string{fmt.Sprintf("turn:%s?transport=udp", raw.LocalAddr())}, "username": user, "credential": pass}})
	return string(b)
}

// TestThePageThroughARelay: the page opens a channel through a relay; and
// where it cannot, it says why within seconds, not when the engine gives
// up: no relay gave an address (the relay refused the credentials), or no
// pair of addresses could be tried (the relay told an IPv6 address, the
// server is at an IPv4 one: ICE would wait for ever).
func TestThePageThroughARelay(t *testing.T) {
	host := pageInChrome(t, "", loopback)
	for _, c := range []struct {
		name    string
		told    net.IP
		right   bool
		failure []string
	}{
		{"carries", net.IPv4(127, 0, 0, 1), true, nil},
		{"refused", net.IPv4(127, 0, 0, 1), false, []string{"no relay gave an address", "answered 400"}},
		{"another family", net.ParseIP("2001:db8::1"), true, []string{"no pair of addresses could be tried", "IPv6 2001:db8::1", "IPv4 127.0.0.1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			answer := echoServer(t, "127.0.0.1")
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			start := time.Now()
			conn, err := host.Bridge.Dial(ctx, answer, relayOn(t, c.told, c.right))
			took := time.Since(start)
			if c.failure == nil {
				if err != nil {
					t.Fatal(err)
				}
				echoes(t, conn)
				return
			}
			if err == nil {
				conn.Close()
				t.Fatal("a channel opened")
			}
			t.Logf("after %v: %v", took.Round(100*time.Millisecond), err)
			for _, f := range c.failure {
				if !strings.Contains(err.Error(), f) {
					t.Errorf("the failure does not say %q", f)
				}
			}
			if took > 20*time.Second {
				t.Errorf("said after %v", took)
			}
		})
	}
}

// A browser of before Chrome 74 gives a candidate's text, and not what is in it by name: the page
// reads a relay's address there.
func TestThePageInAnOldBrowser(t *testing.T) {
	host := pageInChrome(t, `
RTCPeerConnection = class extends RTCPeerConnection {
  set onicecandidate(f) {
    this.addEventListener('icecandidate', (e) => f({candidate: e.candidate && {candidate: e.candidate.candidate}}));
  }
};`, loopback)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	conn, err := host.Bridge.Dial(ctx, echoServer(t, "127.0.0.1"), relayOn(t, net.IPv4(127, 0, 0, 1), true))
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, conn)
}

// A browser without WebRTC says so at once, as one that can open no channel, whatever the network.
func TestThePageInABrowserWithoutWebRTC(t *testing.T) {
	host := pageInChrome(t, "delete window.RTCPeerConnection;")
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	_, err := host.Bridge.Dial(ctx, echoServer(t, "127.0.0.1"), "")
	var why transport.RTCUnable
	if !errors.As(err, &why) || !strings.Contains(string(why), "RTCPeerConnection is not defined") {
		t.Errorf("%v", err)
	}
}

// A browser that finds no address of the device and says that it is done, as Chrome 83 does where
// the network changes, can open no channel either, whether through a relay or not. Straight the page
// says so after two seconds, and the next time at once.
func TestThePageInABrowserThatIsDoneWithoutAnAddress(t *testing.T) {
	host := pageInChrome(t, `
RTCPeerConnection = class extends RTCPeerConnection {
  constructor() { super({iceTransportPolicy: 'relay'}); }
  get iceGatheringState() { return 'complete'; }
  set onicecandidate(f) { setTimeout(() => f({candidate: null}), 10); }
  set onicegatheringstatechange(f) { setTimeout(f, 10); }
};`, loopback)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	answer := echoServer(t, "127.0.0.1")
	for i, c := range []struct {
		servers, why string
		most         time.Duration
	}{
		{relayOn(t, net.IPv4(127, 0, 0, 1), true), "no relay gave an address", 60 * time.Second}, // Chrome begins meanwhile
		{"", "finds no address of the device", 10 * time.Second},
		{"", "finds no address of the device", time.Second},
	} {
		start := time.Now()
		_, err := host.Bridge.Dial(ctx, answer, c.servers)
		var why transport.RTCUnable
		if !errors.As(err, &why) || !strings.Contains(string(why), c.why) {
			t.Errorf("the %d. time: %v", i+1, err)
		}
		if took := time.Since(start); took > c.most {
			t.Errorf("said after %v, the %d. time", took, i+1)
		}
	}
}

// A channel that was let go before the browser found an address does not count against it. (The
// page's clock goes ten times as fast.)
func TestAChannelLetGoDoesNotCount(t *testing.T) {
	host := pageInChrome(t, "const later = setTimeout; setTimeout = (f, ms) => later(f, ms / 10);", loopback)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	var why transport.RTCUnable
	if _, err := host.Bridge.Dial(ctx, "", "no JSON"); !errors.As(err, &why) { // once the page is there
		t.Fatal(err)
	}
	answer := echoServer(t, "127.0.0.1")
	host.Open(1000, answer, "")
	host.Close(1000)
	time.Sleep(time.Second)
	conn, err := host.Bridge.Dial(ctx, answer, "")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, conn)
}
