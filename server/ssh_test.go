// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/iprodev/novracore/internal/config"
)

// The SSH way: the link's chain carries the session in an SSH channel;
// the server greets as OpenSSH does; a stranger, or a wrong password, or
// another host key, gets nowhere.
func TestSSH(t *testing.T) {
	port := freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundSSH, Listen: fmt.Sprintf("127.0.0.1:%d", port), Address: "127.0.0.1",
			User: "ops", Secret: "a-long-enough-secret"})
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	last := p.Chains[len(p.Chains)-1]
	if last.Stages() != "relay > ssh > direct" {
		t.Fatalf("the last way: %s", last.Stages())
	}
	withOptions(t, last, func(o map[string]any) {
		if o["server"] != fmt.Sprintf("127.0.0.1:%d", port) || o["user"] != "ops" || o["password"] != "a-long-enough-secret" || len(fmt.Sprint(o["host_key"])) != 64 {
			t.Errorf("the SSH chain: %v", o)
		}
	})

	dest, body := payloadServer(t, 1<<20)
	ch, err := build(t, last, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	for range 2 {
		got, err := fetch(t, ch, dest.URL)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("fetched %d bytes, %v", len(got), err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if a, err := ch.Stages()[0].(accounter).Account(ctx); err != nil || a.Name != "alice" {
		t.Errorf("alice's account: %+v, %v", a, err)
	}

	// What a scanner sees first is OpenSSH's greeting.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(conn, "SSH-2.0-OpenSSH_9.6\r\n")
	greeting, _ := bufio.NewReader(conn).ReadString('\n')
	conn.Close()
	if strings.TrimSpace(greeting) != "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" {
		t.Errorf("the server's greeting: %q", greeting)
	}
	// A wrong password, as an SSH client would try it, is turned down, after a second.
	began := time.Now()
	_, err = ssh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &ssh.ClientConfig{
		User: "ops", Auth: []ssh.AuthMethod{ssh.Password("guess")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "unable to authenticate") || time.Since(began) < time.Second {
		t.Errorf("a wrong password: %v after %v", err, time.Since(began))
	}
	// Another host key in the link: the client does not go on.
	wrong := withOptions(t, last, func(o map[string]any) { o["host_key"] = strings.Repeat("ab", 32) })
	if ch, err := build(t, wrong, 10*time.Second); err == nil || !strings.Contains(err.Error(), "host key") {
		if ch != nil {
			ch.Close()
		}
		t.Errorf("another host key: %v", err)
	}
}
