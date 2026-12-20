// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux && !android

package e2e

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iprodev/novracore/server"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// output is what a program wrote, readable while it still writes.
type output struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

// whoAsked is a web server that answers every request with the address
// the request came from.
const whoAsked = `
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("from " + self.client_address[0]).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
`

// askAndEnd is a client that sends its request, says at once that it has
// no more to send, and prints the last line of what comes back.
const askAndEnd = `
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 15)
s.sendall(b"GET / HTTP/1.0\r\n\r\n")
s.shutdown(socket.SHUT_WR)
got = b""
while True:
    part = s.recv(4096)
    if not part: break
    got += part
print(got.decode().splitlines()[-1] if got else "nothing", end="")
`

// The real programs, on a real kernel, with the whole system's traffic in
// the tunnel device. Two networks of their own stand for two machines, a
// client and a server with a cable between them:
//
//	client  10.77.0.2 ──── 10.77.0.1  server, which also has the
//	                                  "public" addresses 198.51.100.1-3
//
// The server runs the tunnel's server on a public address, and a web server that
// says where each request came from. The client runs novra connect with a
// tunnel device, and curl stands for its applications.
func TestSystemTunnel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"unshare", "nsenter", "curl", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}
	dir := t.TempDir()
	build := exec.Command("go", "build", "-o", dir+string(filepath.Separator), "github.com/iprodev/novracore/cmd/novra", "github.com/iprodev/novracore/internal/e2e/tunnelserver")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the programs: %v\n%s", err, out)
	}
	novra, tunnelserver := filepath.Join(dir, "novra"), filepath.Join(dir, "tunnelserver")

	// Two networks, each held open by a process that sleeps in it.
	hold := func() int {
		cmd := exec.Command("unshare", "-n", "sleep", "600")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cmd.Process.Kill()
			cmd.Wait()
		})
		// unshare has replaced itself with sleep once the network is
		// the process's own.
		for i := 0; i < 200; i++ {
			own, err := netns.GetFromPid(cmd.Process.Pid)
			if err == nil {
				root, _ := netns.Get()
				same := own.Equal(root)
				own.Close()
				root.Close()
				if !same {
					return cmd.Process.Pid
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("a network of its own did not come up")
		return 0
	}
	clientPID, serverPID := hold(), hold()
	in := func(pid int, name string, args ...string) *exec.Cmd {
		return exec.Command("nsenter", append([]string{"-t", strconv.Itoa(pid), "-n", "--", name}, args...)...)
	}
	handle := func(pid int) *netlink.Handle {
		ns, err := netns.GetFromPid(pid)
		if err != nil {
			t.Fatal(err)
		}
		defer ns.Close()
		h, err := netlink.NewHandleAt(ns)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Close)
		return h
	}
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}

	// The cable.
	cable := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "nvc" + strconv.Itoa(clientPID%10000)}, PeerName: "nvs" + strconv.Itoa(serverPID%10000)}
	if err := netlink.LinkAdd(cable); err != nil {
		t.Skipf("a cable between the networks: %v", err)
	}
	clientEnd, _ := netlink.LinkByName(cable.Name)
	serverEnd, _ := netlink.LinkByName(cable.PeerName)
	must("the client's end", netlink.LinkSetNsPid(clientEnd, clientPID))
	must("the server's end", netlink.LinkSetNsPid(serverEnd, serverPID))
	addr := func(text string) *netlink.Addr {
		a, err := netlink.ParseAddr(text)
		must(text, err)
		return a
	}
	for _, side := range []struct {
		pid   int
		link  string
		addrs []string
		lo    []string
	}{
		{clientPID, cable.Name, []string{"10.77.0.2/24"}, nil},
		{serverPID, cable.PeerName, []string{"10.77.0.1/24"}, []string{"198.51.100.1/32", "198.51.100.2/32", "198.51.100.3/32"}},
	} {
		h := handle(side.pid)
		lo, err := h.LinkByName("lo")
		must("lo", err)
		must("lo up", h.LinkSetUp(lo))
		for _, a := range side.lo {
			must(a, h.AddrAdd(lo, addr(a)))
		}
		link, err := h.LinkByName(side.link)
		must(side.link, err)
		for _, a := range side.addrs {
			must(a, h.AddrAdd(link, addr(a)))
		}
		must(side.link+" up", h.LinkSetUp(link))
		if side.pid == clientPID {
			must("the client's default route", h.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Gw: net.IPv4(10, 77, 0, 1)}))
		}
	}

	// The server's side.
	start := func(log string, cmd *exec.Cmd) *output {
		t.Helper()
		out := &output{}
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Start(); err != nil {
			t.Fatalf("%s: %v", log, err)
		}
		t.Cleanup(func() {
			cmd.Process.Kill()
			cmd.Wait()
			if t.Failed() {
				t.Logf("%s:\n%s", log, out.String())
			}
		})
		return out
	}
	private, public, err := server.GenerateKey()
	must("the server's key", err)
	key := filepath.Join(dir, "key")
	must("the server's key", os.WriteFile(key, []byte(server.FormatKey(private)+"\n"), 0o600))
	start("the web server", in(serverPID, "python3", "-c", whoAsked, "8082"))
	start("the tunnel's server", in(serverPID, tunnelserver, "-zone", "t.example", "-key", key, "-listen", "198.51.100.1:5399"))
	link, err := server.Link(server.LinkOptions{
		Name: "System", Zone: "t.example", PublicKey: public, Resolvers: []string{"198.51.100.1:5399"},
	})
	must("the link", err)
	link = linkAtTestRate(t, link)

	// What the client's applications see: who the web server says asked.
	ask := func(url string) string {
		out, err := in(clientPID, "curl", "-s", "--noproxy", "*", "-m", "15", url).Output()
		if err != nil {
			return "failed: " + err.Error()
		}
		return string(out)
	}
	deadline := time.Now().Add(10 * time.Second)
	for ask("http://198.51.100.1:8082/") != "from 10.77.0.2" {
		if time.Now().After(deadline) {
			t.Fatalf("before any tunnel, the web server says: %s", ask("http://198.51.100.1:8082/"))
		}
		time.Sleep(100 * time.Millisecond)
	}

	// The client's side.
	store := filepath.Join(dir, "store")
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(novra, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("novra %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	id := run("profile", "add", "-dir", store, link)
	run("settings", "set", "-dir", store, "socks5.listen", "off")
	run("settings", "set", "-dir", store, "health.targets", "198.51.100.1:8082")
	run("settings", "set", "-dir", store, "tun.enabled", "true")
	run("settings", "set", "-dir", store, "tun.name", "novrasys0")
	run("settings", "set", "-dir", store, "routing.rules", `[{"ip":["198.51.100.2"],"action":"direct"},{"ip":["198.51.100.3"],"action":"block"}]`)

	connect := in(clientPID, novra, "connect", "-dir", store, "-v", id)
	log := start("novra connect", connect)
	connected := func() bool { return strings.Contains(log.String(), "msg=connected") }
	deadline = time.Now().Add(40 * time.Second)
	for !connected() {
		if time.Now().After(deadline) {
			t.Fatalf("novra connect did not connect:\n%s", log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(log.String(), "tun=novrasys0") {
		t.Errorf("the device is not named in the log:\n%s", log.String())
	}

	for url, want := range map[string]string{
		// Through the device and the tunnel: the server's own relay
		// asked, from the server's own address.
		"http://198.51.100.1:8082/": "from 198.51.100.1",
		// The local network is reached as before, from the client's
		// own address, without the engine.
		"http://10.77.0.1:8082/": "from 10.77.0.2",
		// What the rules send directly goes into the device and out
		// again past it, from the client's own address.
		"http://198.51.100.2:8082/": "from 10.77.0.2",
	} {
		got := ask(url)
		if got != want {
			t.Errorf("%s with the tunnel up: %q, want %q", url, got, want)
		}
		t.Logf("%s: %s", url, got)
	}
	// A program that ends its side as soon as it has asked still gets
	// its answer, through the device and the tunnel.
	out, err := in(clientPID, "python3", "-c", askAndEnd, "198.51.100.1", "8082").CombinedOutput()
	if string(out) != "from 198.51.100.1" {
		t.Errorf("a client that ended its side after asking got %q, %v", out, err)
	}
	// What the rules refuse is refused.
	got := ask("http://198.51.100.3:8082/")
	if !strings.HasPrefix(got, "failed") {
		t.Errorf("a destination the rules refuse answered %q", got)
	}
	t.Logf("http://198.51.100.3:8082/: %s", got)
	// Much through the device at once.
	results := make(chan string, 20)
	for i := 0; i < cap(results); i++ {
		go func() { results <- ask("http://198.51.100.1:8082/") }()
	}
	for i := 0; i < cap(results); i++ {
		if got := <-results; got != "from 198.51.100.1" {
			t.Errorf("one of many at once: %q", got)
		}
	}

	// Stopping puts the system back: the device and the rules are gone,
	// and the applications reach the network as before.
	must("stopping novra connect", connect.Process.Signal(syscall.SIGINT))
	stopped := make(chan struct{})
	go func() {
		connect.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(20 * time.Second):
		t.Fatalf("novra connect did not stop:\n%s", log.String())
	}
	if got := ask("http://198.51.100.1:8082/"); got != "from 10.77.0.2" {
		t.Errorf("after stopping, the web server says: %q", got)
	}
	client := handle(clientPID)
	if _, err := client.LinkByName("novrasys0"); err == nil {
		t.Error("the device outlived novra connect")
	}
	rules, _ := client.RuleList(netlink.FAMILY_V4)
	for _, r := range rules {
		if r.Priority != 0 && r.Priority != 32766 && r.Priority != 32767 {
			t.Errorf("a rule outlived novra connect: %s", r.String())
		}
	}

	// A run that is killed leaves its rules; the next takes them away
	// and works.
	again := in(clientPID, novra, "connect", "-dir", store, "-v", id)
	log = start("novra connect, again", again)
	deadline = time.Now().Add(40 * time.Second)
	for !strings.Contains(log.String(), "msg=connected") {
		if time.Now().After(deadline) {
			t.Fatalf("the second run did not connect:\n%s", log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	// nsenter is what was started; the program is its child, and is
	// killed by name.
	exec.Command("pkill", "-9", "-f", novra+" connect").Run()
	again.Wait()
	time.Sleep(300 * time.Millisecond)
	third := in(clientPID, novra, "connect", "-dir", store, "-v", id)
	log = start("novra connect, after a kill", third)
	deadline = time.Now().Add(40 * time.Second)
	for !strings.Contains(log.String(), "msg=connected") {
		if time.Now().After(deadline) {
			t.Fatalf("the run after a kill did not connect:\n%s", log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got := ask("http://198.51.100.1:8082/"); got != "from 198.51.100.1" {
		t.Errorf("after a kill and a new run: %q", got)
	}
	for _, line := range strings.Split(log.String(), "\n") {
		if strings.Contains(line, "msg=connected") {
			t.Log(line)
		}
	}
}
