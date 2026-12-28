// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// lines keeps a log's.
type lines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lines) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(b)
}

// with returns the last line that has text in it, waiting for one.
func (l *lines) with(t *testing.T, text string, d time.Duration) string {
	t.Helper()
	for until := time.Now().Add(d); ; time.Sleep(50 * time.Millisecond) {
		l.mu.Lock()
		all := strings.Split(l.buf.String(), "\n")
		l.mu.Unlock()
		for i := len(all) - 1; i >= 0; i-- {
			if strings.Contains(all[i], text) {
				return all[i]
			}
		}
		if time.Now().After(until) {
			t.Fatalf("no line with %q in:\n%s", text, strings.Join(all[max(0, len(all)-30):], "\n"))
		}
	}
}

// lossyLine is a line to a UDP port that loses one packet in each few, each way, and all of
// them once it is cut.
type lossyLine struct {
	at  *net.UDPConn
	cut atomic.Bool
}

func newLossyLine(t *testing.T, to string, each int) *lossyLine {
	t.Helper()
	server := netip.MustParseAddrPort(to)
	at, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { at.Close() })
	l := &lossyLine{at: at}
	passes := func(n *int) bool { *n++; return !l.cut.Load() && *n%each != 0 }
	go func() {
		buf := make([]byte, 1<<16)
		up := 0
		far := map[netip.AddrPort]*net.UDPConn{}
		for {
			n, from, err := at.ReadFromUDPAddrPort(buf)
			if err != nil {
				for _, c := range far {
					c.Close()
				}
				return
			}
			c := far[from]
			if c == nil {
				if c, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(server)); err != nil {
					return
				}
				far[from] = c
				go func() {
					buf := make([]byte, 1<<16)
					down := 0
					for {
						n, err := c.Read(buf)
						if err != nil {
							return
						}
						if passes(&down) {
							at.WriteToUDPAddrPort(buf[:n], from)
						}
					}
				}()
			}
			if passes(&up) {
				c.Write(buf[:n])
			}
		}
	}()
	return l
}

// The line that says the end of a way over QUIC says, at both ends, by what it was decided
// how much to send, how many packets went, how many in a hundred were lost, and how soon the
// far end answered: what the system knows of a connection over TCP, and of none over UDP.
func TestTheEndOfAWayOverQUICSaysWhatWasLost(t *testing.T) {
	at := fmt.Sprintf("127.0.0.1:%d", freeUDPRange(t, 1))
	line := newLossyLine(t, at, 25)
	dir := t.TempDir()
	priv, _, _ := noise.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(noise.FormatKey(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alice, _ := NewUser("alice")
	f := &File{
		Exit:     Exit{AllowPrivate: true},
		Inbounds: []Inbound{{Type: InboundQUIC, Listen: at, Address: line.at.LocalAddr().String(), Obfs: "a password"}},
		Users:    []User{alice}, API: &API{Listen: fmt.Sprintf("127.0.0.1:%d", freePort(t, false)), Token: NewToken()}, State: "state.json",
	}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	var served, went lines
	keep := func(l *lines) *slog.Logger {
		return slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	ts := runServerWith(t, path, keep(&served), nil)
	link, _ := ts.UserLink("alice")
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	dest, body := payloadServer(t, 1<<20)
	up := func() *chain.Chain {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{Logger: keep(&went)}, p.Chains[0])
		if err != nil {
			t.Fatal(err)
		}
		if got, err := fetch(t, ch, dest.URL); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("fetched %d bytes, %v", len(got), err)
		}
		return ch
	}
	of := regexp.MustCompile(`control=bbr "packets sent"=(\d+) lost=(\d+\.\d)% "round trip"=(\S+)`)
	says := func(what string, line string) (sent int, lost float64) {
		t.Helper()
		t.Log(line)
		m := of.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("%s: %s", what, line)
		}
		sent, _ = strconv.Atoi(m[1])
		lost, _ = strconv.ParseFloat(m[2], 64)
		if rtt, err := time.ParseDuration(m[3]); err != nil || rtt < 0 || rtt > 5*time.Second {
			t.Errorf("%s: a round trip of %s", what, m[3])
		}
		return sent, lost
	}

	// One the client is done with.
	up().Close()
	if sent, lost := says("the server, a session over", served.with(t, "a way ended with its session", 10*time.Second)); sent < 700 || lost < 1 || lost > 10 {
		t.Errorf("the server sent %d packets for a megabyte and lost %.1f%% of them, of a line that loses 4%%", sent, lost)
	}
	says("the client, a session over", went.with(t, "a way ended with its session", time.Second))

	// One the network ends.
	ch := up()
	defer ch.Close()
	line.cut.Store(true)
	fetching := make(chan struct{})
	client := clientOver(t, ch)
	client.Timeout = 5 * time.Second
	go func() { // something that asks for an answer
		defer close(fetching)
		if resp, err := client.Get(dest.URL); err == nil {
			resp.Body.Close()
			t.Error("fetched over a line that was cut")
		}
	}()
	<-fetching
	says("the client, a way lost", went.with(t, "a way to the server was lost", 60*time.Second))
	if sent, _ := says("the server, a way lost", served.with(t, "a way was lost", 60*time.Second)); sent < 700 {
		t.Errorf("the server sent %d packets for a megabyte", sent)
	}
}
