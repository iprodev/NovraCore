// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"context"
	"encoding/hex"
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
)

// browserPage opens a data channel to the server with the answer it is
// given, sends 256 KiB through it in 16 KiB messages and reports when all
// of it came back.
const browserPage = `<!doctype html><script>
(async () => {
  const report = (s) => fetch('/result', {method: 'POST', body: s});
  try {
    const pc = new RTCPeerConnection(await (await fetch('/config')).json());
    const dc = pc.createDataChannel('data');
    dc.binaryType = 'arraybuffer';
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    const r = await fetch('/answer', {method: 'POST', body: offer.sdp});
    await pc.setRemoteDescription({type: 'answer', sdp: await r.text()});
    const total = 256 * 1024;
    let got = 0;
    dc.onopen = () => {
      for (let i = 0; i < total / 16384; i++) dc.send(new Uint8Array(16384).fill(i));
    };
    dc.onmessage = (e) => { got += e.data.byteLength; if (got >= total) report('ok ' + got); };
    setTimeout(() => report('timeout ' + pc.iceConnectionState + ' ' + pc.connectionState + ' ' + dc.readyState + ' ' + got), 20000);
  } catch (e) { report('error ' + e); }
})();
</script>`

// capturing keeps the first packet of each kind a socket reads.
type capturing struct {
	net.PacketConn
	mu   sync.Mutex
	stun []byte
	dtls [][]byte // the first DTLS datagrams
}

func (c *capturing) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		c.mu.Lock()
		if IsSTUN(b[:n]) {
			if c.stun == nil {
				c.stun = append([]byte(nil), b[:n]...)
			}
		} else if isDTLS(b[:n]) && len(c.dtls) < 8 {
			c.dtls = append(c.dtls, append([]byte(nil), b[:n]...))
		}
		c.mu.Unlock()
	}
	return n, a, err
}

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

// TestABrowserReachesTheServer has Chrome, as a phone's WebView would,
// open a data channel to the server with no signaling but the answer.
func TestABrowserReachesTheServer(t *testing.T) {
	if testing.Short() {
		t.Skip("starts Chrome")
	}
	pc := browserTo(t, "{}", nil)
	if os.Getenv("NOVRA_CAPTURE") != "" {
		pc.mu.Lock()
		t.Logf("check: %s", hex.EncodeToString(pc.stun))
		for _, d := range pc.dtls {
			t.Logf("dtls: %s", hex.EncodeToString(d))
		}
		pc.mu.Unlock()
	}
}

// browserTo has Chrome open a data channel to a server, its peer
// connection made with config (RTCConfiguration as JSON), and send 256
// KiB through it and back. Where serve is given, the server's socket
// is given to it, its address known, before Chrome starts.
func browserTo(t *testing.T, config string, serve func(net.Addr)) *capturing {
	t.Helper()
	chrome := chromePath(t)
	cert, err := NewCertificate(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := ParseFingerprint(Fingerprint(cert.Certificate[0]))
	creds := NewCredentials()
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc := &capturing{PacketConn: raw}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Credentials: creds, Certificate: cert, Handle: func(_ context.Context, c net.Conn) {
		defer c.Close()
		io.Copy(c, c)
	}}
	go srv.Serve(ctx, pc)
	t.Cleanup(func() { raw.Close() })
	if serve != nil {
		serve(raw.LocalAddr())
	}
	at := netip.MustParseAddrPort(raw.LocalAddr().String())
	r := inChrome(t, chrome, browserPage, config, func(offer string) string { return Answer(creds, fp, at, OfferMid(offer)) })
	if !strings.HasPrefix(r, "ok ") {
		t.Fatalf("the browser: %s", r)
	}
	return pc
}

// inChrome shows Chrome a page, which opens a peer connection made with config to the
// server whose answer is given, and returns what it reports.
func inChrome(t *testing.T, chrome, page, config string, answer func(offer string) string) string {
	t.Helper()
	result := make(chan string, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, page) })
	mux.HandleFunc("/config", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, config) })
	mux.HandleFunc("/answer", func(w http.ResponseWriter, r *http.Request) {
		offer, _ := io.ReadAll(r.Body)
		io.WriteString(w, answer(string(offer)))
	})
	mux.HandleFunc("/result", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		result <- string(b)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ln, mux)
	defer ln.Close()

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
	select {
	case r := <-result:
		return r
	case <-time.After(70 * time.Second):
		t.Fatal("the browser said nothing")
	}
	return ""
}
