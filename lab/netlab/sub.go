// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// A subscription's page behind the CDN, which a client that knows nothing yet
// fetches with no tunnel: "novra profile add https://...", in a home of its own.
const (
	pageAddr = "203.0.113.4"
	pageName = "page.lab.test"
	dnsAddr  = "203.0.113.53"
	falseIP  = "10.10.34.36" // what a network answers for a site it hides
	pageSize = 6 << 10
)

// fetchPages has the page fetched again and again, and says how soon it came.
func fetchPages(o *options, cl, sv *space, l *line, cdn *front, ca, link string) error {
	cert, err := cdn.leaf(pageName, chainBytes)
	if err != nil {
		return err
	}
	var asked atomic.Int64
	if err := sv.in(func() error {
		ln, err := net.Listen("tcp4", pageAddr+":443")
		if err != nil {
			return err
		}
		body := link + "\n" + strings.Repeat("# what a panel says of the account\n", pageSize)[:pageSize-len(link)-1]
		web := &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			asked.Add(1)
			w.Header().Set("Profile-Title", "Lab")
			io.WriteString(w, body)
		}), TLSConfig: &tls.Config{NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{cert}}}
		go web.ServeTLS(ln, "", "")
		pc, err := net.ListenPacket("udp4", dnsAddr+":53")
		if err != nil {
			return err
		}
		go answerNames(pc, o)
		return nil
	}); err != nil {
		return fmt.Errorf("the page: %w", err)
	}
	// The CDN is at each of its addresses.
	for _, r := range split(o.cdnRanges) {
		nat, err := sv.start(filepath.Join(o.work, "nat.log"), nil, "iptables", "-t", "nat", "-A", "PREROUTING", "-p", "tcp", "-d", r, "--dport", "443", "-j", "DNAT", "--to-destination", pageAddr+":443")
		if err != nil {
			return err
		}
		if err := nat.Wait(); err != nil {
			b, _ := os.ReadFile(filepath.Join(o.work, "nat.log"))
			return fmt.Errorf("iptables: %w: %s", err, b)
		}
	}
	resolv := filepath.Join(o.work, "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver "+dnsAddr+"\noptions timeout:5 attempts:2\n"), 0o644); err != nil {
		return err
	}
	for run := range o.subs {
		home := filepath.Join(o.work, fmt.Sprint("fresh", run))
		os.MkdirAll(home, 0o700)
		if o.settings != "" {
			os.MkdirAll(filepath.Join(home, "novra"), 0o700)
			os.WriteFile(filepath.Join(home, "novra", "settings.json"), []byte(o.settings), 0o600)
		}
		log := filepath.Join(o.work, "add-page.log")
		began := time.Now()
		c, err := cl.start(log, []string{"SSL_CERT_FILE=" + ca, "HOME=" + home, "XDG_CONFIG_HOME=" + home},
			"unshare", "-m", "sh", "-c", `mount --bind "$0" /etc/resolv.conf && exec "$@"`, resolv, o.client, "profile", "add", "https://"+pageName+"/sub/a-customer")
		if err != nil {
			return err
		}
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		select {
		case err = <-done:
		case <-time.After(60 * time.Second):
			c.Process.Kill()
			err = errors.New("nothing in 60 s")
		}
		took := time.Since(began)
		b, _ := os.ReadFile(log)
		told, n, _, _ := l.rule.told(began)
		how := "came"
		if err != nil {
			how = "did not come: " + strings.TrimSpace(tail(b, 1))
			if exit := (*exec.ExitError)(nil); !errors.As(err, &exit) {
				how = err.Error()
			}
		}
		fmt.Printf("%-44s #%d %5.2f s  %s; %d connections; %s\n", o.name, run+1, took.Seconds(), how, n, told)
	}
	return nil
}

// answerNames answers for the page's name: with an address of the CDN's, or, false,
// with one of the local network's, or not at all.
func answerNames(pc net.PacketConn, o *options) {
	b := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			return
		}
		var m dnsmessage.Message
		if m.Unpack(b[:n]) != nil || len(m.Questions) != 1 || o.dns == "none" {
			continue
		}
		m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
		at := netip.MustParseAddr(falseIP)
		if o.dns != "false" {
			at = netip.MustParsePrefix(split(o.cdnRanges)[len(split(o.cdnRanges))-1]).Addr().Next()
		}
		if m.Questions[0].Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: at.As4()}}}
		}
		if out, err := m.Pack(); err == nil {
			pc.WriteTo(out, from)
		}
	}
}
