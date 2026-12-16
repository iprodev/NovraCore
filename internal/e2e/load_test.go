// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/server"
)

// A server with many users at once, as a program of its own, and what it
// holds of the machine: each user's device a session over one TCP
// connection, each of its applications' connections a stream inside it,
// and a socket towards each destination. A device may hold at most as
// many as the server's limits say, and a connection left unused is
// ended, its socket with it.
//
// It runs only when asked (NOVRA_LOAD=1; NOVRA_LOAD_USERS and
// NOVRA_LOAD_STREAMS change its size), and says what it measured.
func TestManyUsers(t *testing.T) {
	if os.Getenv("NOVRA_LOAD") == "" {
		t.Skip("NOVRA_LOAD=1 runs it")
	}
	users := envInt("NOVRA_LOAD_USERS", 300)
	streams := envInt("NOVRA_LOAD_STREAMS", 40)
	const most, idle = 32, 10

	dir := t.TempDir()
	build := exec.Command("go", "build", "-o", dir+string(filepath.Separator), "github.com/iprodev/novracore/internal/e2e/tunnelserver")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the server: %v\n%s", err, out)
	}

	// The destinations: a server that answers what it is sent and keeps
	// each connection until it is closed.
	sink, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	var held atomic.Int64
	go func() {
		for {
			c, err := sink.Accept()
			if err != nil {
				return
			}
			go func() {
				held.Add(1)
				defer held.Add(-1)
				// Without splicing, which would hold a pipe, two files,
				// for each connection of this test's own.
				io.CopyBuffer(struct{ io.Writer }{c}, struct{ io.Reader }{c}, make([]byte, 512))
				c.Close()
			}()
		}
	}()

	tlsPort, apiPort := freeTCP(t), freeTCP(t)
	f := server.File{
		Exit:     server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort)}},
		API:      &server.API{Listen: fmt.Sprintf("127.0.0.1:%d", apiPort), Token: server.NewToken()},
		State:    "state.json",
		Limits:   server.Limits{Streams: most, IdleS: idle},
	}
	for i := range users {
		u, err := server.NewUser(fmt.Sprintf("u%d", i))
		if err != nil {
			t.Fatal(err)
		}
		f.Users = append(f.Users, u)
	}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	priv, _, _ := server.GenerateKey()
	os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)+"\n"), 0o600)
	srv := exec.Command(filepath.Join(dir, "tunnelserver"), "-config", path)
	srv.Stderr = os.Stderr
	pprof := os.Getenv("NOVRA_LOAD_PPROF")
	if pprof != "" {
		srv.Env = append(os.Environ(), "NOVRA_PPROF="+pprof)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		srv.Process.Signal(os.Interrupt)
		srv.Wait()
	}()
	api := fmt.Sprintf("http://127.0.0.1:%d", apiPort)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	link := func(name string) (string, error) {
		req, _ := http.NewRequest("GET", api+"/api/users/"+name+"/link", nil)
		req.Header.Set("Authorization", "Bearer "+f.API.Token)
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		var got struct {
			Link string `json:"link"`
		}
		body, _ := io.ReadAll(resp.Body)
		if err := json.Unmarshal(body, &got); err != nil || got.Link == "" {
			return "", fmt.Errorf("%d %s", resp.StatusCode, bytes.TrimSpace(body))
		}
		return got.Link, nil
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, err := link("u0"); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the server's API does not answer: %v", err)
		}
	}
	base := measure(t, srv.Process.Pid)
	t.Logf("the server alone: %d files open, %d MB", base.files, base.rss>>20)

	// Every user connects, each from a device of their own, and opens
	// streams to the destinations, each kept open.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	chains := make([]*chain.Chain, users)
	var (
		mu      sync.Mutex
		carried []net.Conn
		refused atomic.Int64
		wg      sync.WaitGroup
		gate    = make(chan struct{}, 24)
		failMu  sync.Mutex
		failed  error
	)
	fail := func(err error) {
		failMu.Lock()
		defer failMu.Unlock()
		if failed == nil {
			failed = err
		}
	}
	start := time.Now()
	for i := range users {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gate <- struct{}{}
			defer func() { <-gate }()
			l, err := link(fmt.Sprintf("u%d", i))
			if err != nil {
				fail(err)
				return
			}
			p, err := config.DecodeLink(l)
			if err != nil {
				fail(err)
				return
			}
			ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, p.Chains[0])
			if err != nil {
				fail(fmt.Errorf("u%d: %w", i, err))
				return
			}
			chains[i] = ch
			d, err := ch.Dialer()
			if err != nil {
				fail(err)
				return
			}
			dst, _ := transport.ParseAddress(sink.Addr().String())
			for range streams {
				s, err := d.DialStream(ctx, dst)
				if err == nil {
					s.SetDeadline(time.Now().Add(5 * time.Second))
					_, err = s.Write([]byte("ping"))
					if err == nil {
						_, err = io.ReadFull(s, make([]byte, 4))
					}
					s.SetDeadline(time.Time{})
				}
				if err != nil {
					refused.Add(1)
					if s != nil {
						s.Close()
					}
					continue
				}
				mu.Lock()
				carried = append(carried, s)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if failed != nil {
		t.Fatal(failed)
	}
	own := measure(t, os.Getpid())
	t.Logf("this test's process: %d files open", own.files)
	if os.Getenv("NOVRA_LOAD_SS") != "" {
		out, _ := exec.Command("sh", "-c", fmt.Sprintf("ss -tanp | grep 'pid=%d,' | awk '{print $1, $5}' | sed 's/:[0-9]*$//' | sort | uniq -c | sort -rn | head; ls -l /proc/%d/fd | awk '{print $NF}' | sed 's/[0-9]*//g' | sort | uniq -c | sort -rn | head", os.Getpid(), os.Getpid())).CombinedOutput()
		t.Logf("%s", out)
	}
	took := time.Since(start)
	peak := measure(t, srv.Process.Pid)
	t.Logf("%d users, %d streams each asked for in %v: %d carried, %d refused (at most %d a session)", users, streams, took.Round(time.Millisecond), len(carried), refused.Load(), most)
	t.Logf("the server at the peak: %d files open, %d MB, %d connections held at the destinations", peak.files, peak.rss>>20, held.Load())
	if pprof != "" {
		if resp, err := http.Get("http://" + pprof + "/debug/pprof/heap"); err == nil {
			out, _ := os.Create(filepath.Join(os.TempDir(), "novra-load-heap.pb.gz"))
			io.Copy(out, resp.Body)
			out.Close()
			resp.Body.Close()
		}
		if resp, err := http.Get("http://" + pprof + "/debug/pprof/goroutine?debug=1"); err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Logf("goroutines: %s", strings.SplitN(string(body), "\n", 2)[0])
		}
	}
	if want := users * min(streams, most); len(carried) != want {
		t.Errorf("carried %d, want %d", len(carried), want)
	}
	// What a server holds is a socket for each device and one for each
	// carried connection, and little more.
	if extra := peak.files - base.files - users - len(carried); extra > users/10+64 {
		t.Errorf("the server holds %d files more than a socket a device and a carried connection", extra)
	}

	// Left unused, the connections are ended, and their sockets go; the
	// devices' sessions stay.
	time.Sleep((idle + 6) * time.Second)
	after := measure(t, srv.Process.Pid)
	t.Logf("after %d s unused: %d files open, %d MB, %d connections held at the destinations", idle+6, after.files, after.rss>>20, held.Load())
	if after.files > base.files+users+users/10+64 {
		t.Errorf("after the connections went unused, the server still holds %d files", after.files)
	}
	if held.Load() != 0 {
		t.Errorf("%d connections are still held at the destinations", held.Load())
	}
	for _, s := range carried {
		s.Close()
	}
	for _, ch := range chains {
		if ch != nil {
			ch.Close()
		}
	}
}

type measured struct {
	files int
	rss   int64
}

// measure is what process pid holds: its open files and its memory.
func measure(t *testing.T, pid int) measured {
	t.Helper()
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		t.Fatal(err)
	}
	m := measured{files: len(entries)}
	status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for line := range strings.SplitSeq(string(status), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			kb, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "kB")), 10, 64)
			m.rss = kb << 10
		}
	}
	return m
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return def
}

func freeTCP(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}
