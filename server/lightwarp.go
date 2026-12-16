// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// LightWarp (github.com/iprodev/LightWarp) is a pool of Cloudflare WARP
// tunnels on the server's machine, served as SOCKS5 on 127.0.0.1:40000:
// the routing sends to it, as an outbound, the sites that refuse the
// server's own address. The server reads and drives it over its API, and
// has it installed as it has itself brought up to date: it asks its root
// helper, in UpdateRequestFile.

// LightWarp is how the server reaches the LightWarp beside it.
type LightWarp struct {
	// API is LightWarp's API: 127.0.0.1:9090 if empty.
	API string `json:"api,omitempty"`
	// Token is the API's bearer token, if it has one.
	Token string `json:"token,omitempty"`
	// RenewH is how many hours apart the tunnels get new accounts, one at
	// a time, for new addresses: never if 0.
	RenewH int `json:"renew_h,omitempty"`
}

const (
	// LightWarpSOCKS is where LightWarp serves its pool, as it installs.
	LightWarpSOCKS = "127.0.0.1:40000"
	// LightWarpBin is where its installer puts it.
	LightWarpBin = "/usr/local/bin/lightwarp"
	// LightWarpResultFile is what the root helper wrote of the last
	// install or removal.
	LightWarpResultFile = "lightwarp-result.json"
	lightWarpAPI        = "127.0.0.1:9090"
	// MaxLightWarp is how many tunnels it may be asked to run.
	MaxLightWarp = 64
)

func (l *LightWarp) api() string {
	if l == nil || l.API == "" {
		return lightWarpAPI
	}
	return l.API
}

// Validate checks where LightWarp is reached: on this machine.
func (l *LightWarp) Validate() error {
	if l == nil {
		return nil
	}
	if l.API != "" {
		host, port, err := net.SplitHostPort(l.API)
		if p, perr := strconv.Atoi(port); err != nil || perr != nil || p < 1 || p > 65535 || !isLoopbackHost(host) {
			return fmt.Errorf("lightwarp: api: an address on this machine, such as %s", lightWarpAPI)
		}
	}
	if len(l.Token) > 200 || strings.ContainsAny(l.Token, " \r\n") {
		return fmt.Errorf("lightwarp: token: one word")
	}
	if l.RenewH < 0 || (l.RenewH > 0 && l.RenewH < 6) || l.RenewH > 24*30 {
		return fmt.Errorf("lightwarp: renew_h: hours from 6 to 720, or 0 for never")
	}
	return nil
}

// LightWarpView is LightWarp as the server sees it.
type LightWarpView struct {
	// Settings are how it is reached; the token is not given back, only
	// whether there is one.
	Settings LightWarp `json:"settings"`
	HasToken bool      `json:"has_token,omitempty"`
	// Installed is whether it is on the machine; Can, whether the server
	// can have it installed or removed from here (NovraServer v0.46.0 or
	// later); Asked, what was asked and not yet done; Last, how that went.
	Installed bool          `json:"installed"`
	Can       bool          `json:"can"`
	Asked     string        `json:"asked,omitempty"`
	Last      *UpdateResult `json:"last,omitempty"`
	// Status is LightWarp's own, as its API gives it, while it runs;
	// Error, why it could not be read.
	Status json.RawMessage `json:"status,omitempty"`
	Error  string          `json:"error,omitempty"`
	// SOCKS is where an outbound reaches its pool.
	SOCKS string `json:"socks"`
	// Renewed is when a tunnel last got a new account by RenewH.
	Renewed time.Time `json:"renewed,omitzero"`
}

// lightWarpCall calls LightWarp's API.
func (s *Server) lightWarpCall(ctx context.Context, method, path string, body any) (json.RawMessage, int, error) {
	l := s.File().LightWarp
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+l.api()+path, rd)
	if err != nil {
		return nil, 0, err
	}
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if l != nil && l.Token != "" {
		req.Header.Set("Authorization", "Bearer "+l.Token)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("LightWarp does not answer at %s: is it installed and running?", l.api())
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return nil, resp.StatusCode, fmt.Errorf("LightWarp: %s", e.Error)
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, resp.StatusCode, fmt.Errorf("LightWarp refused the token: set the one in /etc/lightwarp/config.yaml")
		}
		return nil, resp.StatusCode, fmt.Errorf("LightWarp answered %s", resp.Status)
	}
	if !json.Valid(b) {
		return nil, resp.StatusCode, fmt.Errorf("LightWarp did not answer in JSON")
	}
	return b, resp.StatusCode, nil
}

// LightWarp says how LightWarp stands.
func (s *Server) LightWarp(ctx context.Context) LightWarpView {
	var v LightWarpView
	if l := s.File().LightWarp; l != nil {
		v.Settings = *l
		v.HasToken = l.Token != ""
		v.Settings.Token = ""
	}
	v.SOCKS = LightWarpSOCKS
	if _, err := os.Stat(LightWarpBin); err == nil {
		v.Installed = true
	}
	v.Can = s.helperDoes("lightwarp")
	if raw, err := os.ReadFile(filepath.Join(s.dir, UpdateRequestFile)); err == nil {
		if asked, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "lightwarp:"); ok {
			v.Asked = asked
		}
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, LightWarpResultFile)); err == nil {
		var r UpdateResult
		if json.Unmarshal(raw, &r) == nil {
			v.Last = &r
		}
	}
	status, _, err := s.lightWarpCall(ctx, http.MethodGet, "/api/status", nil)
	if err != nil {
		v.Error = err.Error()
	} else {
		v.Status = status
		var st struct {
			PoolSocks string `json:"pool_socks"`
		}
		if json.Unmarshal(status, &st) == nil && st.PoolSocks != "" {
			v.SOCKS = st.PoolSocks
		}
	}
	s.lwMu.Lock()
	v.Renewed = s.lwRenewed
	s.lwMu.Unlock()
	return v
}

// SetLightWarp sets how LightWarp is reached; a token left empty keeps
// the one there is, unless KeepToken is false.
func (s *Server) SetLightWarp(l LightWarp, clearToken bool) error {
	if err := l.Validate(); err != nil {
		return badRequest("%v", err)
	}
	_, err := s.change(func(f *File) error {
		if l.Token == "" && !clearToken && f.LightWarp != nil {
			l.Token = f.LightWarp.Token
		}
		if l == (LightWarp{}) {
			f.LightWarp = nil
		} else {
			f.LightWarp = &l
		}
		return nil
	})
	return err
}

// LightWarpAction has LightWarp do something: "check" checks every
// tunnel, "reload" reads its configuration again, and "check", "rotate"
// or "replace" with a slot does that to one tunnel. It gives back what
// LightWarp answers.
func (s *Server) LightWarpAction(ctx context.Context, action string, slot int) (json.RawMessage, error) {
	path := ""
	switch {
	case slot == 0 && action == "check":
		path = "/api/check"
	case slot == 0 && action == "reload":
		path = "/api/reload"
	case slot > 0 && slot <= MaxLightWarp && (action == "check" || action == "rotate" || action == "replace"):
		path = fmt.Sprintf("/api/slots/%d/%s", slot, action)
	default:
		return nil, badRequest("lightwarp: check or reload, or for a tunnel check, rotate or replace")
	}
	b, code, err := s.lightWarpCall(ctx, http.MethodPost, path, nil)
	if err != nil {
		if code >= 400 && code < 500 {
			return nil, &apiError{http.StatusConflict, err.Error(), ErrConfig}
		}
		return nil, &apiError{http.StatusBadGateway, err.Error(), ErrConfig}
	}
	return b, nil
}

// helperDoes reports whether the root helper the installer set up does
// what (its file says what it does beside updates).
func (s *Server) helperDoes(what string) bool {
	b, err := os.ReadFile(filepath.Join(s.dir, UpdaterFile))
	if err != nil {
		return false
	}
	return strings.Contains(" "+strings.Join(strings.Fields(string(b)), " ")+" ", " "+what+" ")
}

// AskLightWarp asks the root helper to install LightWarp with count
// tunnels (again, with another count), or to remove it if count is 0.
func (s *Server) AskLightWarp(count int) error {
	if count < 0 || count > MaxLightWarp {
		return badRequest("lightwarp: count: 1 to %d tunnels, or 0 to remove it", MaxLightWarp)
	}
	if !s.helperDoes("lightwarp") {
		return &apiError{http.StatusConflict, "this server cannot install LightWarp from here: run its installer once more on it (NovraServer v0.46.0 or later sets that up)", ErrConfig}
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, UpdateRequestFile)); err == nil && strings.TrimSpace(string(raw)) != "" {
		return &apiError{http.StatusConflict, "something else was asked of the server and is not done yet: try again in a minute", ErrConfig}
	}
	what := "lightwarp:remove"
	if count > 0 {
		what = "lightwarp:" + strconv.Itoa(count)
	}
	path := filepath.Join(s.dir, UpdateRequestFile)
	if err := os.WriteFile(path+".new", []byte(what+"\n"), 0o640); err != nil {
		return fmt.Errorf("it could not be asked for: %w", err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		os.Remove(path + ".new")
		return fmt.Errorf("it could not be asked for: %w", err)
	}
	return nil
}

// keepLightWarp gives LightWarp's tunnels new accounts as RenewH says,
// one at a time, a few minutes apart, so that the pool goes on.
func (s *Server) keepLightWarp(ctx context.Context) {
	next := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
		l := s.File().LightWarp
		if l == nil || l.RenewH == 0 {
			continue
		}
		s.lwMu.Lock()
		last := s.lwRenewed
		s.lwMu.Unlock()
		status, _, err := s.lightWarpCall(ctx, http.MethodGet, "/api/status", nil)
		if err != nil {
			continue
		}
		var st struct {
			Count int `json:"count"`
		}
		if json.Unmarshal(status, &st) != nil || st.Count == 0 {
			continue
		}
		// Each tunnel in turn, spread over RenewH.
		every := time.Duration(l.RenewH) * time.Hour / time.Duration(st.Count)
		if !last.IsZero() && s.now().Sub(last) < every {
			continue
		}
		next = next%st.Count + 1
		if _, err := s.LightWarpAction(ctx, "replace", next); err != nil {
			s.log.Warn("a LightWarp tunnel could not get a new account", "slot", next, "err", err)
		} else {
			s.log.Info("a LightWarp tunnel got a new account", "slot", next)
		}
		s.lwMu.Lock()
		s.lwRenewed = s.now()
		s.lwMu.Unlock()
	}
}
