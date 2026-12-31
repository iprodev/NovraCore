// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build darwin || windows

package e2e

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/server"
)

// desktopOutput is what a program wrote, readable while it still writes.
type desktopOutput struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (o *desktopOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.Write(p)
}

func (o *desktopOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

// The real programs on a real macOS or Windows machine, with the whole
// system's traffic in the tunnel device and then the system's proxy
// pointed at the engine: what the app does there. The tunnel's server runs
// on this machine and reaches the internet for the client; the engine's
// own sockets go around the device.
//
// It changes the machine's network settings for a while, so it runs only
// where NOVRA_SYSTEM_TEST is 1 (CI's machines), as root or an
// administrator. On Windows NOVRA_WINTUN names wintun.dll.
func TestSystemDesktop(t *testing.T) {
	if os.Getenv("NOVRA_SYSTEM_TEST") != "1" {
		t.Skip("changes the machine's network settings: NOVRA_SYSTEM_TEST=1 to run it")
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("needs curl")
	}
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	dir, err := os.MkdirTemp("", "nv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	build := exec.Command("go", "build", "-o", dir+string(filepath.Separator),
		"github.com/iprodev/novracore/cmd/novra", "github.com/iprodev/novracore/cmd/novrad", "github.com/iprodev/novracore/internal/e2e/tunnelserver")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the programs: %v\n%s", err, out)
	}
	novra, novrad, tunnelserver := filepath.Join(dir, "novra"+exe), filepath.Join(dir, "novrad"+exe), filepath.Join(dir, "tunnelserver"+exe)
	if runtime.GOOS == "windows" {
		dll := os.Getenv("NOVRA_WINTUN")
		b, err := os.ReadFile(dll)
		if err != nil {
			t.Fatalf("wintun.dll (NOVRA_WINTUN): %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "wintun.dll"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	start := func(log string, cmd *exec.Cmd) *desktopOutput {
		t.Helper()
		out := &desktopOutput{}
		cmd.Stdout, cmd.Stderr = out, out
		must(log, cmd.Start())
		t.Cleanup(func() {
			cmd.Process.Kill()
			cmd.Wait()
			if t.Failed() {
				t.Logf("%s:\n%s", log, out.String())
			}
		})
		return out
	}

	// The tunnel's server, on this machine.
	private, public, err := server.GenerateKey()
	must("the server's key", err)
	key := filepath.Join(dir, "key")
	must("the server's key", os.WriteFile(key, []byte(server.FormatKey(private)+"\n"), 0o600))
	// Its own traffic goes past the client's device, as from another
	// machine.
	start("the tunnel's server", exec.Command(tunnelserver, "-zone", "t.example", "-key", key, "-listen", "127.0.0.1:5399", "-bind"))
	link, err := server.Link(server.LinkOptions{Name: "Desktop", Zone: "t.example", PublicKey: public, Resolvers: []string{"127.0.0.1:5399"}})
	must("the link", err)
	// The whole machine's traffic goes into the device: at a rate it need
	// not wait on (atTestRate).
	link = linkAtTestRate(t, link)

	// What the applications see: whether a page comes, and its status.
	ask := func(url string, extra ...string) string {
		args := append([]string{"-s", "-o", os.DevNull, "-w", "%{http_code}", "-m", "20"}, extra...)
		out, err := exec.Command(curl, append(args, url)...).Output()
		if err != nil {
			return "failed: " + err.Error()
		}
		return string(out)
	}
	// 1.0.0.1 is Cloudflare's resolver, which answers http with a
	// redirect; the rules below refuse it while the tunnel is up, which
	// shows that applications' traffic goes into the device.
	const refused = "http://1.0.0.1/"
	if got := ask(refused); strings.HasPrefix(got, "failed") {
		t.Skipf("this machine does not reach the internet: %s", got)
	}

	store := filepath.Join(dir, "store")
	env := append(os.Environ(), "NOVRA_DIR="+store)
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(novra, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("novra %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	id := run("profile", "add", link)
	run("settings", "set", "health.targets", "1.1.1.1:443")
	run("settings", "set", "routing.rules", `[{"ip":["1.0.0.1"],"action":"block"}]`)

	engine := exec.Command(novrad, "-dir", store, "-v")
	engine.Env = env
	log := start("novrad", engine)
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(log.String(), "the engine is running") {
		if time.Now().After(deadline) {
			t.Fatalf("novrad did not start:\n%s", log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}

	before := systemSettings(t)
	// Where this machine's traffic goes, while the device is up: said
	// when something fails.
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, cmd := range [][]string{{"netstat", "-rn"}, {"ifconfig"}, {"route", "-n", "get", "1.1.1.1"}, {"route", "print"}, {"ipconfig", "/all"}} {
			if _, err := exec.LookPath(cmd[0]); err != nil || (runtime.GOOS == "windows") != (cmd[0] == "route" && cmd[1] == "print" || cmd[0] == "ipconfig") {
				continue
			}
			out, _ := exec.Command(cmd[0], cmd[1:]...).CombinedOutput()
			t.Logf("%s:\n%s", strings.Join(cmd, " "), out)
		}
	})

	// The whole system's traffic, in the device.
	t.Run("device", func(t *testing.T) {
		run("settings", "set", "tun.enabled", "true")
		run("settings", "set", "system_proxy", "false")
		up := exec.Command(novra, "up", id)
		up.Env = env
		if out, err := up.CombinedOutput(); err != nil {
			for _, cmd := range [][]string{{"netstat", "-rn", "-f", "inet"}, {"route", "-n", "get", "1.1.1.1"}, {"route", "print", "-4"}} {
				if _, lerr := exec.LookPath(cmd[0]); lerr != nil || (runtime.GOOS == "windows") != (cmd[1] == "print") {
					continue
				}
				routes, _ := exec.Command(cmd[0], cmd[1:]...).CombinedOutput()
				t.Logf("with the device up, %s:\n%s", strings.Join(cmd, " "), routes)
			}
			t.Fatalf("novra up: %v\n%s", err, out)
		}
		t.Cleanup(func() { run("down") })
		status := run("status")
		t.Logf("status:\n%s", status)
		if systemSettings(t) == before {
			t.Error("with the device up the system asks for names as it did before")
		}
		for url, want := range map[string]string{
			// Through the device, the tunnel and the server here, and
			// by name, so through the device's resolver too.
			"https://www.cloudflare.com/cdn-cgi/trace": "200",
			"http://1.1.1.1/":                          "301",
		} {
			if got := ask(url, "--noproxy", "*"); got != want {
				t.Errorf("%s with the device up: %s, want %s", url, got, want)
			}
		}
		if got := ask(refused, "--noproxy", "*"); !strings.HasPrefix(got, "failed") && got != "000" {
			t.Errorf("%s, which the rules refuse, answered %s with the device up: the traffic went around it", refused, got)
		}
		run("down")
		if got := ask(refused); strings.HasPrefix(got, "failed") {
			t.Errorf("after the device went: %s", got)
		}
		if after := systemSettings(t); after != before {
			t.Errorf("the system's settings were not put back:\nbefore\n%s\nafter\n%s", before, after)
		}
	})

	// The system's proxy, pointed at the engine.
	t.Run("proxy", func(t *testing.T) {
		run("settings", "set", "tun.enabled", "false")
		run("settings", "set", "http.listen", "127.0.0.1:8118")
		run("settings", "set", "system_proxy", "true")
		run("up", id)
		t.Cleanup(func() { run("down") })
		set := systemSettings(t)
		if !strings.Contains(set, "8118") {
			t.Errorf("the system's proxy does not point at the engine:\n%s", set)
		}
		if got := ask("https://www.cloudflare.com/cdn-cgi/trace", "-x", "http://127.0.0.1:8118"); got != "200" {
			t.Errorf("through the engine's proxy: %s", got)
		}
		if got := ask(refused, "-x", "http://127.0.0.1:8118"); got == "301" {
			t.Errorf("%s, which the rules refuse, answered through the proxy", refused)
		}
		run("down")
		if after := systemSettings(t); after != before {
			t.Errorf("the system's proxy was not put back:\nbefore\n%s\nafter\n%s", before, after)
		}
	})

	// An engine that is killed leaves the system's proxy pointing at it,
	// or the system asking its device for names; the next start puts that
	// back.
	for _, c := range []struct{ name, tun, proxy string }{{"recovery", "false", "true"}, {"recovery of the device", "true", "false"}} {
		t.Run(c.name, func(t *testing.T) {
			run("settings", "set", "tun.enabled", c.tun)
			run("settings", "set", "system_proxy", c.proxy)
			run("up", id)
			if set := systemSettings(t); set == before {
				t.Fatal("nothing of the system's was set")
			}
			engine.Process.Kill()
			engine.Wait()
			engine = exec.Command(novrad, "-dir", store, "-v")
			engine.Env = env
			relog := start("novrad, again", engine)
			deadline := time.Now().Add(20 * time.Second)
			for !strings.Contains(relog.String(), "the engine is running") {
				if time.Now().After(deadline) {
					t.Fatalf("novrad did not start again:\n%s", relog.String())
				}
				time.Sleep(100 * time.Millisecond)
			}
			if after := systemSettings(t); after != before {
				t.Errorf("the next start did not put the system's settings back:\nbefore\n%s\nafter\n%s", before, after)
			}
		})
	}
}

// systemSettings returns the system's settings the engine changes, as
// text to compare: the resolvers and proxies of each network service on
// macOS, the user's Internet settings on Windows and whom the system asks
// for which names there.
func systemSettings(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	if runtime.GOOS == "windows" {
		out, _ := exec.Command("reg", "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`).CombinedOutput()
		for _, line := range strings.Split(string(out), "\n") {
			if f := strings.Fields(line); len(f) >= 3 && strings.HasPrefix(f[0], "Proxy") {
				b.WriteString(strings.Join(f, " ") + "\n")
			}
		}
		rules, _ := exec.Command("reg", "query", `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`).Output()
		for _, line := range strings.Fields(string(rules)) {
			if strings.HasSuffix(line, "}") {
				b.WriteString("a rule for names " + line + "\n")
			}
		}
		return b.String()
	}
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		t.Fatalf("networksetup: %v", err)
	}
	for _, svc := range strings.Split(string(out), "\n")[1:] {
		svc = strings.TrimSpace(svc)
		if svc == "" || strings.HasPrefix(svc, "*") {
			continue
		}
		for _, what := range []string{"-getdnsservers", "-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy", "-getproxybypassdomains"} {
			got, _ := exec.Command("networksetup", what, svc).Output()
			said := strings.Join(strings.Fields(string(got)), " ")
			// A proxy that is off is off, whatever server it names.
			if strings.HasPrefix(said, "Enabled: No") {
				said = "off"
			}
			b.WriteString(svc + " " + what + ": " + said + "\n")
		}
	}
	return b.String()
}
