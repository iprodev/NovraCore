// SPDX-License-Identifier: AGPL-3.0-or-later

package hostrtc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/rtc"
)

const testPage = `<!doctype html><script>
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

// TestThePageInChrome runs the page the app's WebView loads in Chrome: a
// stream through it goes to a server and back.
func TestThePageInChrome(t *testing.T) {
	if testing.Short() {
		t.Skip("starts Chrome")
	}
	chrome := chromePath(t)
	cert, err := rtc.NewCertificate(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := rtc.ParseFingerprint(rtc.Fingerprint(cert.Certificate[0]))
	creds := rtc.NewCredentials()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &rtc.Server{Credentials: creds, Certificate: cert, Handle: func(_ context.Context, c net.Conn) {
		defer c.Close()
		io.Copy(c, c)
	}}
	go srv.Serve(ctx, pc)

	// The page is in Chrome, as in the app's WebView: what the app would
	// post to its port goes as server-sent events, and what it posts comes
	// back as POSTs.
	out := make(chan string, 1024)
	host := NewPort(func(m string) error {
		out <- m
		return nil
	})
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, testPage, Script()) })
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
	defer ln.Close()
	go http.Serve(ln, mux)
	// Chrome may still be writing its profile as it is stopped: removed
	// after, as far as it can be.
	dir, err := os.MkdirTemp("", "chrome")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cmd := exec.Command(chrome, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
		"--allow-loopback-in-peer-connection", "--user-data-dir="+dir, fmt.Sprintf("http://%s/", ln.Addr()))
	cmd.Env = append(os.Environ(), "NO_PROXY=*", "no_proxy=*")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()

	dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer dcancel()
	answer := rtc.Answer(creds, fp, netip.MustParseAddrPort(pc.LocalAddr().String()), "")
	c, err := host.Bridge.Dial(dctx, answer, "")
	if err != nil {
		t.Fatal(err)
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
