// SPDX-License-Identifier: AGPL-3.0-or-later

// Phone is Novra's engine as the app on a phone runs it (package mobile), with the command
// line's own arguments, for netlab to run it in the place of the client's program:
//
//	phone connect -v -listen 127.0.0.1:1080 LINK
//
// The network it is on is what the file phone/net in its home says, "mobile 432-35" as an
// Android phone names it, or nothing for one that is not a mobile one. SIGUSR1 is what the
// phone's system says of the network (Service.NetworkChanged); SIGTERM ends it.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/iprodev/novracore/mobile"
)

type host struct {
	dir string
	out *os.File

	mu     sync.Mutex
	silent string
	state  string
}

func (h *host) OpenTun(string, int, string, string, string) (int, error) {
	return 0, errors.New("no tunnel device here")
}
func (h *host) Resolvers() string { return "" }
func (h *host) Network() string {
	b, _ := os.ReadFile(filepath.Join(h.dir, "net"))
	return strings.TrimSpace(string(b))
}

// Event writes a line of the log as the command line does, and what the status says beside.
func (h *host) Event(event string) {
	var u struct {
		Log    map[string]any `json:"log"`
		Status *struct {
			State  string `json:"state"`
			Silent string `json:"silent"`
		} `json:"status"`
		Scan *struct {
			State string `json:"state"`
			Done  int    `json:"done"`
			Total int    `json:"total"`
			Found []struct {
				Address string `json:"address"`
				RTT     int    `json:"rtt_ms"`
				Works   bool   `json:"works"`
				Stopped bool   `json:"stopped"`
			} `json:"found"`
			Error string `json:"error"`
		} `json:"cdn_scan"`
	}
	if json.Unmarshal([]byte(event), &u) != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := u.Status; s != nil && (s.Silent != h.silent || s.State != h.state) {
		h.silent, h.state = s.Silent, s.State
		fmt.Fprintf(h.out, "time=%s level=INFO msg=\"the status\" state=%s silent=%q\n", now(), s.State, s.Silent)
	}
	if s := u.Scan; s != nil {
		works, stopped := 0, 0
		for _, f := range s.Found {
			if f.Works {
				works++
			}
			if f.Stopped {
				stopped++
			}
		}
		fmt.Fprintf(h.out, "time=%s level=INFO msg=\"a search of the CDN\" state=%s done=%d/%d found=%d works=%d stopped=%d error=%q\n", now(), s.State, s.Done, s.Total, len(s.Found), works, stopped, s.Error)
	}
	if u.Log == nil {
		return
	}
	fmt.Fprintf(h.out, "time=%v level=%v msg=%s", u.Log["time"], u.Log["level"], quoted(u.Log["msg"]))
	keys := make([]string, 0, len(u.Log))
	for k := range u.Log {
		if k != "time" && k != "level" && k != "msg" {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		fmt.Fprintf(h.out, " %s=%s", k, quoted(u.Log[k]))
	}
	fmt.Fprintln(h.out)
}

func quoted(v any) string {
	s := fmt.Sprint(v)
	if s == "" || strings.ContainsAny(s, " =\"\n") {
		return fmt.Sprintf("%q", s)
	}
	return s
}

func main() {
	args := os.Args[1:]
	listen, link := "127.0.0.1:1080", args[len(args)-1]
	for i, a := range args {
		if a == "-listen" {
			listen = args[i+1]
		}
	}
	home := os.Getenv("HOME")
	h := &host{dir: filepath.Join(home, "phone"), out: os.Stderr}
	os.MkdirAll(h.dir, 0o700)
	os.Stderr, _ = os.Open(os.DevNull) // the engine's own log, which comes as events too
	s, err := mobile.Start(h.dir, h)
	check(h, err)
	call := func(method string, params any) string {
		b, _ := json.Marshal(params)
		out, err := s.Call(method, string(b))
		check(h, err)
		return out
	}
	settings := map[string]any{}
	check(h, json.Unmarshal([]byte(call("settings.get", struct{}{})), &settings))
	if b, err := os.ReadFile(filepath.Join(home, "novra", "settings.json")); err == nil {
		json.Unmarshal(b, &settings)
	}
	settings["tun"] = map[string]any{"enabled": false}
	settings["socks5"] = map[string]any{"listen": listen}
	settings["log"] = map[string]any{"level": "debug"}
	call("settings.put", map[string]any{"settings": settings})
	var got struct {
		ID      string `json:"id"`
		Profile struct {
			ID string `json:"id"`
		} `json:"profile"`
	}
	json.Unmarshal([]byte(call("profiles.import", map[string]any{"link": link, "id": "lab", "replace": true})), &got)
	id := got.ID
	if id == "" {
		id = got.Profile.ID
	}
	if id == "" {
		id = "lab"
	}
	news := make(chan os.Signal, 16)
	signal.Notify(news, syscall.SIGUSR1)
	go func() {
		for range news {
			s.NetworkChanged()
		}
	}()
	if search := os.Getenv("PHONE_SCAN"); search != "" {
		params := map[string]any{}
		check(h, json.Unmarshal([]byte(search), &params))
		params["profile"] = id
		call("cdn.scan", params)
	} else {
		call("engine.connect", map[string]any{"profile": id, "keep_trying": true})
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	<-stop
	s.Close()
}

func check(h *host, err error) {
	if err != nil {
		fmt.Fprintf(h.out, "time=%s level=ERROR msg=%q\n", now(), err.Error())
		os.Exit(1)
	}
}
