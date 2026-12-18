// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/control"
	"github.com/iprodev/novracore/internal/service"
)

// output is a buffer two goroutines may use.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

func TestCommandLine(t *testing.T) {
	var out, errOut output
	if status := run(context.Background(), []string{"version"}, &out, &errOut); status != 0 || !strings.HasPrefix(out.String(), "novrad ") {
		t.Errorf("version: status %d, %q", status, out.String())
	}
	out = output{}
	if status := run(context.Background(), []string{"help"}, &out, &errOut); status != 0 || out.String() != usage {
		t.Errorf("help: status %d", status)
	}
	for name, c := range map[string]struct {
		args   []string
		reason string
	}{
		"an option nobody knows": {[]string{"-daemon"}, "novrad: there is no option -daemon"},
		"a word too many":        {[]string{"start"}, `novrad: unexpected argument "start"`},
		"a directory unnamed":    {[]string{"-dir"}, "novrad: -dir needs a value"},
	} {
		var errOut output
		status := run(context.Background(), c.args, &out, &errOut)
		if status != 2 || !strings.HasPrefix(errOut.String(), "usage:\n") || !strings.HasSuffix(errOut.String(), "\n\n"+c.reason+"\n") {
			t.Errorf("%s: status %d\n%s", name, status, errOut.String())
		}
	}
}

// novrad runs until it is told to stop, answers on its socket meanwhile,
// and leaves no socket behind.
func TestRunsUntilStopped(t *testing.T) {
	dir, err := os.MkdirTemp("", "nv")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithCancel(context.Background())
	var out, logged output
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"-dir", dir, "-v"}, &out, &logged) }()

	var client *control.Client
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if client, err = control.Dial(ctx, service.SocketIn(dir)); err == nil {
			break
		}
		select {
		case status := <-done:
			t.Fatalf("novrad ended with %d:\n%s", status, logged.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("novrad does not answer: %v\n%s", err, logged.String())
		}
	}
	status, err := client.Status(ctx)
	if err != nil || status.StateName != "idle" || !strings.HasPrefix(status.Version, "novrad ") {
		t.Errorf("status %+v, %v", status, err)
	}
	client.Close()
	// The line may be written a moment after the socket answers.
	for deadline := time.Now().Add(2 * time.Second); !strings.Contains(logged.String(), `msg="the engine is running" dir=`+dir); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Errorf("the log:\n%s", logged.String())
			break
		}
	}

	// A second one on the same directory does not start.
	var second output
	if status := run(context.Background(), []string{"-dir", dir}, &out, &second); status != 1 || !strings.Contains(second.String(), "already running") {
		t.Errorf("a second novrad: status %d, %s", status, second.String())
	}

	cancel()
	select {
	case status := <-done:
		if status != 0 {
			t.Errorf("novrad ended with %d:\n%s", status, logged.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("novrad did not stop")
	}
	if _, err := os.Stat(filepath.Join(dir, service.SocketName)); err == nil {
		t.Error("the socket was left behind")
	}
	// Settings that cannot be read are said, and nothing is started.
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"socks": 5}`), 0o600)
	var broken output
	if status := run(context.Background(), []string{"-dir", dir}, &out, &broken); status != 1 || !strings.Contains(broken.String(), "settings") {
		t.Errorf("novrad with broken settings: status %d, %s", status, broken.String())
	}
}
