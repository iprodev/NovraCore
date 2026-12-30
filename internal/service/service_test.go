// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !windows

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/control"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// peerVariable tells this test program, run again as another user, to
// ask the engine at that socket for its status and say what it got.
const peerVariable = "NOVRA_SERVICE_TEST_PEER"

// TestMain lets this program be the other user's.
func TestMain(m *testing.M) {
	if socket := os.Getenv(peerVariable); socket != "" {
		os.Exit(askAs(socket))
	}
	os.Exit(m.Run())
}

func askAs(socket string) int {
	c, err := control.Dial(context.Background(), socket)
	if err != nil {
		fmt.Println("dial:", err)
		return 1
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var status control.StatusResult
	err = c.Call(ctx, control.MethodStatus, nil, &status)
	var apiErr *control.Error
	switch {
	case err == nil:
		fmt.Println("answered:", status.State)
	case errors.As(err, &apiErr):
		fmt.Printf("refused %d: %s\n", apiErr.Code, apiErr.Message)
	default:
		fmt.Println("failed:", err)
	}
	return 0
}

// A service of the system answers root, and the members of its group by
// the groups of their programs, and tells anyone else how to be let in.
// It is run with the system's own users, so it needs root.
func TestTheSystemsUsers(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux")
	}
	// A group that is there on every system, and two users that are
	// nobody's: the one that may, by the group its program has, and the
	// one that may not.
	group, err := user.LookupGroupId("65534")
	if err != nil {
		t.Skipf("no group 65534 here: %v", err)
	}
	open, err := os.MkdirTemp("", "nvs")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(open)
	os.Chmod(open, 0o755)
	// This program, where the other users may run it.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(open, "peer")
	if raw, err := os.ReadFile(self); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(program, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(open, "run", "novrad.sock")
	if err := os.Mkdir(filepath.Dir(socket), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{
			Dir: filepath.Join(open, "data"), Socket: socket, Group: group.Name,
			Registry: builtin.Registry(), Version: "novrad test",
			Ready: func(string) { close(ready) },
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("the service did not start")
	}
	if info, err := os.Stat(socket); err != nil || info.Mode().Perm() != 0o666 {
		t.Fatalf("the socket is %v (%v), not open to everyone to knock on", info.Mode(), err)
	}

	gid, _ := strconv.ParseUint(group.Gid, 10, 32)
	ask := func(uid uint32, groups []uint32) string {
		cmd := exec.Command(program, "-test.run=^$")
		cmd.Env = append(os.Environ(), peerVariable+"="+socket)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: 65533, Groups: groups}}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("as user %d: %v: %s", uid, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := ask(65533, []uint32{uint32(gid)}); got != "answered: idle" {
		t.Errorf("a member of %s by its program's groups: %s", group.Name, got)
	}
	got := ask(65532, nil)
	if !strings.HasPrefix(got, fmt.Sprintf("refused %d: ", control.CodeNotAllowed)) || !strings.Contains(got, "usermod -aG "+group.Name+" 65532") {
		t.Errorf("one that is not a member: %s", got)
	}
	// Root, as ever.
	c, err := control.Dial(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Call(context.Background(), control.MethodStatus, nil, nil); err != nil {
		t.Errorf("root: %v", err)
	}
}

// A group that is not there is said at once.
func TestNoSuchGroup(t *testing.T) {
	err := Run(context.Background(), Options{
		Dir: t.TempDir(), Socket: filepath.Join(t.TempDir(), "s"), Group: "no-such-group-here",
		Registry: builtin.Registry(),
	})
	if err == nil || !strings.Contains(err.Error(), "no-such-group-here") {
		t.Fatalf("a service for a group that is not there: %v", err)
	}
}

// The log that an app connected to the service shows, and that its user sends to whoever helps,
// is the engine's: who asked to disconnect is in it.
func TestTheLogSaysWhoDisconnected(t *testing.T) {
	exits := testpeer.NewExits()
	registry := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exits.Spec()} {
		if err := registry.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.MkdirTemp("", "nvs") // short, for the socket's path
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen, settings.Health.Targets = "127.0.0.1:0", []string{"health.test:443"}
	if err := errors.Join(st.PutSettings(settings), st.PutProfile(testpeer.ExitsProfile("home", "a"), false)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{Dir: dir, Registry: registry, Version: "novrad test", Ready: func(socket string) { ready <- socket }})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	var socket string
	select {
	case socket = <-ready:
	case err := <-done:
		done <- nil
		t.Fatal(err)
	}
	c, err := control.Dial(ctx, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Subscribe(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Call(ctx, control.MethodConnect, map[string]string{"profile": "home"}, nil); err != nil {
		t.Fatal(err)
	}
	asked := false
	for {
		select {
		case u := <-c.Events():
			if u.Status != nil && u.Status.State == engine.StateConnected && !asked {
				asked = true
				if err := c.Call(ctx, control.MethodDisconnect, control.DisconnectParams{By: "app"}, nil); err != nil {
					t.Fatal(err)
				}
			}
			if strings.Contains(string(u.Log), `"msg":"disconnecting"`) {
				if !strings.Contains(string(u.Log), "the app's button") {
					t.Errorf("the log has %s", u.Log)
				}
				return
			}
		case <-ctx.Done():
			t.Fatalf("the log does not say who disconnected (asked to: %v)", asked)
		}
	}
}
