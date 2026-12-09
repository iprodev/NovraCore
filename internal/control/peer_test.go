// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iprodev/novracore/internal/config"
)

// A connection the server refuses is told why, and nothing more.
func TestARefusedPeerIsToldWhy(t *testing.T) {
	s := startWith(t, func(net.Conn) (Access, error) {
		return 0, errors.New("not one of ours: sudo usermod -aG novra someone")
	})
	c := s.client(t)
	err := c.Call(context.Background(), MethodStatus, nil, nil)
	if codeOf(err) != CodeNotAllowed || !strings.Contains(err.Error(), "usermod -aG novra someone") {
		t.Fatalf("a refused peer was told %v", err)
	}
	if err := c.Call(context.Background(), MethodProfilesList, nil, nil); err == nil {
		t.Fatal("a refused peer was answered a second time")
	}
}

// A peer that may not name files may do the rest, and send back the
// lists that are there; it may not name others, which root may.
func TestAUserMayNotNameFiles(t *testing.T) {
	// What the next connection may do: the server asks from its own
	// goroutine.
	var access atomic.Int32
	access.Store(int32(AccessUser))
	s := startWith(t, func(net.Conn) (Access, error) { return Access(access.Load()), nil })
	ctx := context.Background()

	settings := config.DefaultSettings()
	settings.Routing.Lists = map[string]string{"work": "/etc/novra/work.txt"}
	if err := s.store.PutSettings(settings); err != nil {
		t.Fatal(err)
	}
	user := s.client(t)
	var got config.Settings
	if err := user.Call(ctx, MethodSettingsGet, nil, &got); err != nil {
		t.Fatal(err)
	}
	got.Routing.Direct = []string{"iran"}
	if err := user.Call(ctx, MethodSettingsPut, SettingsParams{Settings: got}, nil); err != nil {
		t.Fatalf("a user could not change what names no file: %v", err)
	}
	for name, lists := range map[string]map[string]string{
		"another file":    {"work": "/etc/shadow"},
		"one more":        {"work": "/etc/novra/work.txt", "secret": "/root/secret"},
		"one taken away?": {},
	} {
		changed := got
		changed.Routing.Lists = lists
		if name == "one taken away?" {
			// Taking one away names no file, but changes what
			// root set: refused all the same.
			changed.Routing.Direct = nil
		}
		err := user.Call(ctx, MethodSettingsPut, SettingsParams{Settings: changed}, nil)
		if codeOf(err) != CodeNotAllowed {
			t.Errorf("%s: a user changed the lists' files: %v", name, err)
		}
	}
	after, err := s.store.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if after.Routing.Lists["work"] != "/etc/novra/work.txt" || len(after.Routing.Lists) != 1 || len(after.Routing.Direct) != 1 {
		t.Fatalf("what a user could not change was changed: %+v", after.Routing)
	}

	access.Store(int32(AccessAll))
	root := s.client(t)
	got.Routing.Lists = map[string]string{"work": "/etc/novra/other.txt"}
	if err := root.Call(ctx, MethodSettingsPut, SettingsParams{Settings: got}, nil); err != nil {
		t.Fatalf("root could not name a file: %v", err)
	}
}

// The system says who is at the other end of a Unix socket: here, this
// process.
func TestPeerOf(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the system does not say")
	}
	path := filepath.Join(socketDir(t), "p.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
		close(accepted)
	}()
	dialed, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer dialed.Close()
	conn := <-accepted
	if conn == nil {
		t.Fatal("nothing was accepted")
	}
	defer conn.Close()
	p, err := PeerOf(conn)
	if err != nil {
		t.Fatal(err)
	}
	if p.UID != uint32(os.Getuid()) {
		t.Errorf("the peer is user %d, this process is %d", p.UID, os.Getuid())
	}
	if runtime.GOOS == "linux" && (p.PID != int32(os.Getpid()) || p.GID != uint32(os.Getgid())) {
		t.Errorf("the peer is %+v, this process is %d, group %d", p, os.Getpid(), os.Getgid())
	}
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if !p.InGroup(uint32(g)) {
			t.Errorf("the peer is not in this process's group %d: %+v", g, p)
		}
	}
	if _, err := PeerOf(&net.TCPConn{}); err == nil {
		t.Error("a TCP connection was given a peer")
	}
}

// A user is in a group by its process's groups, or by the user database.
func TestInGroup(t *testing.T) {
	database := func(uid uint32) ([]string, error) {
		if uid == 1000 {
			return []string{"1000", "27", "998"}, nil
		}
		return nil, errors.New("no such user")
	}
	for _, c := range []struct {
		uid, gid uint32
		want     bool
	}{{1000, 998, true}, {1000, 27, true}, {1000, 5, false}, {1001, 998, false}} {
		if got := userInGroup(c.uid, c.gid, database); got != c.want {
			t.Errorf("user %d in group %d: %v", c.uid, c.gid, got)
		}
	}
	p := Peer{UID: 4242, GID: 100, Groups: []uint32{7, 998}}
	if !p.InGroup(100) || !p.InGroup(998) {
		t.Errorf("%+v is not in its own groups", p)
	}
}
