// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
)

// The management API speaks JSON over HTTP, on the loopback unless the
// operator says otherwise, and asks for the file's token as a bearer token.
//
//	GET    /api/status              the server's totals
//	GET    /api/users               every user, with what each has used
//	POST   /api/users               add a user (NewUserRequest); its link comes back
//	GET    /api/users/{name}        one user, and its link
//	PATCH  /api/users/{name}        change a user (ChangeUserRequest)
//	DELETE /api/users/{name}        remove a user
//	GET    /api/users/{name}/link   a user's link
//	GET    /api/inbounds            the ways in, with how each fares (WayView)
//	POST   /api/inbounds            add a way in (WaySpec, with settings as PATCH takes them), on a free port; it starts at once
//	PATCH  /api/inbounds/{n}        move way n to another port, or turn it off or on (ChangeWayRequest)
//	DELETE /api/inbounds/{n}        take way n away
//	PUT    /api/inbounds/order      put the ways in another order: {"order": [n…]}, every way's number once
//	PUT    /api/address             set where clients reach the machine ({"address": …, "ways": true to move every way there})
//	GET    /api/system              the machine: processor, memory, disk, network, load, uptime (SystemView)
//	PUT    /api/panel               note the panel that manages the users ({"panel": …}; "" for none)
//	GET    /api/update              whether the server can be brought up to date from here, and how the last went (UpdateView)
//	POST   /api/update              ask for it ({"version": "vX.Y.Z"}, the latest if none); the server starts again when done
//	GET    /api/cdn                 what links give of how the ways through a CDN begin (File.CDN)
//	PUT    /api/cdn                 set it
//	GET    /api/routing             the routing
//	PUT    /api/routing             set the routing
//	POST   /api/routing/test        where a destination goes (RouteTest)
//	GET    /api/routing/observatory how the outbounds do that the routing has tried, and what balancers make of it (ObservatoryView)
//	GET    /api/geo                 the routing's lists: where they come from, and as the server has them (GeoView)
//	PUT    /api/geo                 where they come from (GeoLists); downloaded at once
//	POST   /api/geo/update          download them again now
//	GET    /api/lightwarp           the LightWarp on this machine: installed, how it is reached, its tunnels (LightWarpView)
//	PUT    /api/lightwarp           how it is reached ({"api", "token", "renew_h", "clear_token"})
//	POST   /api/lightwarp/install   have it installed with {"count": N} tunnels, or removed with 0
//	POST   /api/lightwarp/{action}  check every tunnel, or reload its configuration
//	POST   /api/lightwarp/slots/{n}/{action}  check, rotate or replace a tunnel
//	GET    /api/reality             how each reality way's target fares (RealityWatchView)
//	POST   /api/reality/scan        which sites could be targets (RealityScan → RealityCheck…)
//	GET    /api/backup              all that makes this server the one it is (Backup)
//	POST   /api/restore             put a backup in its place, whole or not at all, and start again (RestoreRequest → RestoreResult)
//	POST   /api/reload              read the configuration file again
//
// A failure is {"error": "…"} with a status that says what kind.

// UserView is a user as the API shows it.
type UserView struct {
	Name  string `json:"name"`
	Quota int64  `json:"quota"`
	Up    int64  `json:"up"`
	Down  int64  `json:"down"`
	Used  int64  `json:"used"`
	// Expires is as the file holds it; ExpiresAt is the moment it means.
	Expires   string    `json:"expires,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	Disabled  bool      `json:"disabled"`
	Note      string    `json:"note,omitempty"`
	Sessions  int       `json:"sessions"`
	// Devices is how many devices the user may have connected at once
	// (any number if 0); Online, those connected now.
	Devices int      `json:"devices,omitempty"`
	Online  []Online `json:"online,omitempty"`
	// Hide is what the user's app is not shown of what is left.
	Hide []string `json:"hide,omitempty"`
	// Blocked are the user's devices that are turned away.
	Blocked []string `json:"blocked,omitempty"`
	// LastOnline is when one of the user's devices was last connected:
	// now, while one is.
	LastOnline time.Time `json:"last_online,omitzero"`
	// State is "active", "expired", "used up" or "disabled".
	State string `json:"state"`
	Link  string `json:"link,omitempty"`
	// Shared is what a panel said of the user's use on its other
	// servers, while it is kept.
	Shared *SharedView `json:"shared,omitempty"`
}

// StatusView is the server's totals.
type StatusView struct {
	// Version is the server program's, as it was told (SetVersion).
	Version   string        `json:"version,omitempty"`
	Since     time.Time     `json:"since,omitzero"`
	PublicKey string        `json:"public_key"`
	Users     int           `json:"users"`
	Sessions  int           `json:"sessions"`
	Up        int64         `json:"up"`
	Down      int64         `json:"down"`
	Keyless   *Usage        `json:"keyless,omitempty"`
	Inbounds  []InboundView `json:"inbounds"`
	// Address is where clients reach the machine, as far as the file
	// says.
	Address string `json:"address,omitempty"`
	// Panel is the panel that manages the users, if one does.
	Panel string `json:"panel,omitempty"`
	// Updater is whether the server can be brought up to date through
	// the API (POST /api/update).
	Updater bool `json:"updater,omitempty"`
}

// InboundView is a way in that is on, as the status shows it; Ways
// shows them all, with more of each.
type InboundView struct {
	Type   string `json:"type"`
	Listen string `json:"listen"`
	Name   string `json:"name,omitempty"`
	Zone   string `json:"zone,omitempty"`
	// N is its number, from 1, as /api/inbounds takes them.
	N int `json:"n,omitempty"`
	// State is "serving" or "failed" (Error says why).
	State string `json:"state,omitempty"`
	Error string `json:"error,omitempty"`
}

// NewUserRequest adds a user. Days, if given, is how many days from now
// the user's access lasts; Expires names the end instead.
type NewUserRequest struct {
	Name    string `json:"name"`
	Quota   Bytes  `json:"quota,omitempty"`
	Days    int    `json:"days,omitempty"`
	Expires string `json:"expires,omitempty"`
	Note    string `json:"note,omitempty"`
	Devices int    `json:"devices,omitempty"`
	// Hide is what the user's app is not shown of what is left: "volume",
	// "days".
	Hide []string `json:"hide,omitempty"`
	// Blocked are devices turned away (UserView.Blocked).
	Blocked []string `json:"blocked,omitempty"`
	// Key is the user's private key, in hexadecimal: for a user who has
	// the same key on several servers (a panel's), and so one link for
	// all. A new one if not given.
	Key string `json:"key,omitempty"`
}

// ChangeUserRequest changes a user; what is left out stays as it is.
// AddDays adds days to the user's time (from now, if it had run out);
// Expires "" means never. Reset sets what the user has used back to
// nothing; NewKey gives the user a new key, so that the old link stops
// working.
type ChangeUserRequest struct {
	Quota    *Bytes  `json:"quota,omitempty"`
	Expires  *string `json:"expires,omitempty"`
	AddDays  int     `json:"add_days,omitempty"`
	Disabled *bool   `json:"disabled,omitempty"`
	Note     *string `json:"note,omitempty"`
	Devices  *int    `json:"devices,omitempty"`
	// Hide replaces what the user's app is not shown; [] shows it all.
	Hide *[]string `json:"hide,omitempty"`
	// Blocked replaces the devices turned away; [] lets them all in.
	Blocked *[]string `json:"blocked,omitempty"`
	Reset   bool      `json:"reset,omitempty"`
	NewKey  bool      `json:"new_key,omitempty"`
	// Key sets the user's key (hexadecimal), as NewKey does at random.
	Key string `json:"key,omitempty"`
}

// Errors the user actions return, for callers to tell apart.
var (
	ErrNoUser     = errors.New("server: there is no such user")
	ErrUserExists = errors.New("server: there is a user of that name already")
)

// apiError is a failure with the status it is answered with.
type apiError struct {
	status int
	msg    string
	is     error
}

func (e *apiError) Error() string { return e.msg }
func (e *apiError) Unwrap() error { return e.is }

func notFound(name string) error {
	return &apiError{http.StatusNotFound, fmt.Sprintf("there is no user %q", name), ErrNoUser}
}

func badRequest(format string, a ...any) error {
	return &apiError{http.StatusBadRequest, fmt.Sprintf(format, a...), ErrConfig}
}

func (s *Server) api(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.apiStatus)
	mux.HandleFunc("GET /api/users", s.apiUsers)
	mux.HandleFunc("POST /api/users", s.apiAddUser)
	mux.HandleFunc("GET /api/users/{name}", s.apiUser)
	mux.HandleFunc("PATCH /api/users/{name}", s.apiChangeUser)
	mux.HandleFunc("POST /api/users/batch", s.apiBatch)
	mux.HandleFunc("DELETE /api/users/{name}", s.apiDeleteUser)
	mux.HandleFunc("GET /api/users/{name}/link", s.apiLink)
	mux.HandleFunc("GET /api/reports", s.apiReports)
	mux.HandleFunc("PUT /api/shared", s.apiShared)
	mux.HandleFunc("GET /api/system", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.System(), nil)
	})
	mux.HandleFunc("GET /api/system/history", func(w http.ResponseWriter, r *http.Request) {
		window, _ := strconv.Atoi(r.URL.Query().Get("window"))
		if window == 0 {
			window = 120
		}
		points, err := strconv.Atoi(r.URL.Query().Get("points"))
		if err != nil || points <= 0 {
			points = 300
		}
		reply(w, s.hist.window(window, s.now(), min(points, historyMinute)), nil)
	})
	mux.HandleFunc("GET /api/logs", func(w http.ResponseWriter, r *http.Request) {
		if s.logs == nil {
			reply(w, nil, &apiError{http.StatusNotFound, "this server keeps no log for the API", ErrConfig})
			return
		}
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		lines, last := s.logs.After(after, limit)
		if lines == nil {
			lines = []LogLine{}
		}
		reply(w, map[string]any{"level": levelName(s.logs.Level()), "lines": lines, "last": last, "max_mb": s.logs.FileMax() >> 20, "file_bytes": s.logs.FileSize()}, nil)
	})
	mux.HandleFunc("PUT /api/log", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Level string `json:"level"`
			// MaxMB is how many MB the log's files may hold together.
			MaxMB int `json:"max_mb"`
		}
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if req.Level == "" && req.MaxMB == 0 {
			reply(w, nil, badRequest("say a level or max_mb"))
			return
		}
		if req.Level != "" {
			if err := s.SetLogLevel(req.Level); err != nil {
				reply(w, nil, err)
				return
			}
		}
		if req.MaxMB != 0 {
			if err := s.SetLogMax(req.MaxMB); err != nil {
				reply(w, nil, err)
				return
			}
		}
		reply(w, map[string]any{"level": levelName(s.logs.Level()), "max_mb": s.logs.FileMax() >> 20}, nil)
	})
	mux.HandleFunc("GET /api/udp-fragmentation", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.UDPFragmentation(), nil)
	})
	mux.HandleFunc("PUT /api/udp-fragmentation", func(w http.ResponseWriter, r *http.Request) {
		var req UDPFragmentation
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		err := s.SetUDPFragmentation(req)
		reply(w, s.UDPFragmentation(), err)
	})
	mux.HandleFunc("GET /api/limits", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.File().Limits, nil)
	})
	mux.HandleFunc("PUT /api/limits", func(w http.ResponseWriter, r *http.Request) {
		var req Limits
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		f, err := s.change(func(f *File) error {
			f.Limits = req
			return nil
		})
		if err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, f.Limits, nil)
	})
	mux.HandleFunc("POST /api/restart", func(w http.ResponseWriter, r *http.Request) {
		if s.restart == nil {
			reply(w, nil, &apiError{http.StatusConflict, "this server cannot start itself again: it is not run by systemd", ErrConfig})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]bool{"restarting": true})
		s.log.Info("starting again, as the API asked")
		go func() {
			time.Sleep(300 * time.Millisecond)
			s.restart()
		}()
	})
	mux.HandleFunc("GET /api/inbounds", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.Ways(), nil)
	})
	mux.HandleFunc("POST /api/inbounds", func(w http.ResponseWriter, r *http.Request) {
		var req WaySpec
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		v, err := s.AddWay(req)
		if err != nil {
			reply(w, nil, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(v)
	})
	mux.HandleFunc("PATCH /api/inbounds/{n}", func(w http.ResponseWriter, r *http.Request) {
		n, err := wayNumber(r)
		if err != nil {
			reply(w, nil, err)
			return
		}
		var req ChangeWayRequest
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		v, err := s.ChangeWay(n, req)
		reply(w, v, err)
	})
	mux.HandleFunc("PUT /api/inbounds/{n}/certificate", func(w http.ResponseWriter, r *http.Request) {
		n, err := wayNumber(r)
		if err != nil {
			reply(w, nil, err)
			return
		}
		var req CertRequest
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		views, err := s.SetWayCertificate(r.Context(), n, req)
		reply(w, views, err)
	})
	mux.HandleFunc("PUT /api/inbounds/order", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Order []int `json:"order"`
		}
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		v, err := s.OrderWays(req.Order)
		reply(w, v, err)
	})
	mux.HandleFunc("DELETE /api/inbounds/{n}", func(w http.ResponseWriter, r *http.Request) {
		n, err := wayNumber(r)
		if err == nil {
			err = s.DeleteWay(n)
		}
		if err != nil {
			reply(w, nil, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /api/address", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Address string `json:"address"`
			// Ways has the ways there are reached there too.
			Ways bool `json:"ways,omitempty"`
		}
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if err := s.SetAddress(req.Address, req.Ways); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, s.Status(), nil)
	})
	mux.HandleFunc("PUT /api/panel", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Panel string `json:"panel"`
		}
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if err := s.SetPanel(req.Panel); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, s.Status(), nil)
	})
	mux.HandleFunc("GET /api/update", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.Update(), nil)
	})
	mux.HandleFunc("POST /api/update", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Version string `json:"version,omitempty"`
		}
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if err := s.AskUpdate(req.Version); err != nil {
			reply(w, nil, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(s.Update())
	})
	mux.HandleFunc("GET /api/reality", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.RealityWatch(), nil)
	})
	mux.HandleFunc("POST /api/reality/scan", func(w http.ResponseWriter, r *http.Request) {
		var req RealityScan
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		res, err := s.ScanReality(r.Context(), req)
		reply(w, res, err)
	})
	mux.HandleFunc("GET /api/lightwarp", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.LightWarp(r.Context()), nil)
	})
	mux.HandleFunc("PUT /api/lightwarp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LightWarp
			ClearToken bool `json:"clear_token"`
		}
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if err := s.SetLightWarp(req.LightWarp, req.ClearToken); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, s.LightWarp(r.Context()), nil)
	})
	mux.HandleFunc("POST /api/lightwarp/install", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Count int `json:"count"`
		}
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if err := s.AskLightWarp(req.Count); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, s.LightWarp(r.Context()), nil)
	})
	mux.HandleFunc("POST /api/lightwarp/{action}", func(w http.ResponseWriter, r *http.Request) {
		res, err := s.LightWarpAction(r.Context(), r.PathValue("action"), 0)
		replyRaw(w, res, err)
	})
	mux.HandleFunc("POST /api/lightwarp/slots/{n}/{action}", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.PathValue("n"))
		if err != nil || n < 1 {
			reply(w, nil, badRequest("lightwarp: a tunnel's number"))
			return
		}
		res, err := s.LightWarpAction(r.Context(), r.PathValue("action"), n)
		replyRaw(w, res, err)
	})
	mux.HandleFunc("GET /api/geo", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.Geo(), nil)
	})
	mux.HandleFunc("PUT /api/geo", func(w http.ResponseWriter, r *http.Request) {
		var req GeoLists
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		res, err := s.SetGeo(r.Context(), req)
		reply(w, res, err)
	})
	mux.HandleFunc("POST /api/geo/update", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.UpdateGeo(r.Context()), nil)
	})
	mux.HandleFunc("POST /api/routing/test", func(w http.ResponseWriter, r *http.Request) {
		var req RouteTest
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		res, err := s.TestRoute(r.Context(), req)
		reply(w, res, err)
	})
	mux.HandleFunc("GET /api/routing/observatory", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.Observatory(), nil)
	})
	mux.HandleFunc("GET /api/cover", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.Cover(), nil)
	})
	mux.HandleFunc("PUT /api/cover", func(w http.ResponseWriter, r *http.Request) {
		var req Cover
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if err := s.SetCover(req); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, s.Cover(), nil)
	})
	mux.HandleFunc("GET /api/cdn", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.CDN(), nil)
	})
	mux.HandleFunc("PUT /api/cdn", func(w http.ResponseWriter, r *http.Request) {
		var req hellos.Given
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if err := s.SetCDN(req); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, s.CDN(), nil)
	})
	mux.HandleFunc("GET /api/firsts", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.Firsts(), nil)
	})
	mux.HandleFunc("PUT /api/firsts", func(w http.ResponseWriter, r *http.Request) {
		var req firsts.Given
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if err := s.SetFirsts(req); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, s.Firsts(), nil)
	})
	mux.HandleFunc("GET /api/learn", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.Learn(), nil)
	})
	mux.HandleFunc("PUT /api/learn", func(w http.ResponseWriter, r *http.Request) {
		var req Learn
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if err := s.SetLearn(req); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, s.Learn(), nil)
	})
	mux.HandleFunc("GET /api/routing", func(w http.ResponseWriter, r *http.Request) {
		reply(w, s.Routing(), nil)
	})
	mux.HandleFunc("PUT /api/routing", func(w http.ResponseWriter, r *http.Request) {
		var req Routing
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		if err := s.SetRouting(req); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, s.Routing(), nil)
	})
	mux.HandleFunc("GET /api/backup", s.apiBackup)
	mux.HandleFunc("POST /api/restore", s.apiRestore)
	mux.HandleFunc("POST /api/reload", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Reload(); err != nil {
			reply(w, nil, badRequest("%v", err))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			reply(w, nil, &apiError{http.StatusUnauthorized, "the token is missing or wrong", nil})
			return
		}
		// A batch of changes, or what users have used on a panel's other
		// servers, holds a line for each of thousands of users; a backup, all.
		limit := int64(64 << 10)
		switch r.URL.Path {
		case "/api/users/batch", "/api/shared":
			limit = 32 << 20
		case "/api/restore":
			limit = MaxBackup
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		serveCompressed(w, r, mux)
	})
}

// reply answers with v as JSON, or with err.
// replyRaw answers with JSON as it is, or the error.
func replyRaw(w http.ResponseWriter, b json.RawMessage, err error) {
	if err != nil {
		reply(w, nil, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		status := http.StatusInternalServerError
		var ae *apiError
		if errors.As(err, &ae) {
			status = ae.status
		} else if errors.Is(err, ErrConfig) {
			status = http.StatusBadRequest
		}
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(v)
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badRequest("the request is not as it should be: %v", err)
	}
	return nil
}

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	reply(w, s.Status(), nil)
}

func (s *Server) apiUsers(w http.ResponseWriter, r *http.Request) {
	reply(w, s.Users(), nil)
}

func (s *Server) apiUser(w http.ResponseWriter, r *http.Request) {
	v, err := s.User(r.PathValue("name"))
	reply(w, v, err)
}

func (s *Server) apiAddUser(w http.ResponseWriter, r *http.Request) {
	var req NewUserRequest
	if err := decode(r, &req); err != nil {
		reply(w, nil, err)
		return
	}
	v, err := s.AddUser(req)
	if err != nil {
		reply(w, nil, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) apiChangeUser(w http.ResponseWriter, r *http.Request) {
	var req ChangeUserRequest
	if err := decode(r, &req); err != nil {
		reply(w, nil, err)
		return
	}
	v, err := s.ChangeUser(r.PathValue("name"), req)
	reply(w, v, err)
}

func (s *Server) apiDeleteUser(w http.ResponseWriter, r *http.Request) {
	if err := s.DeleteUser(r.PathValue("name")); err != nil {
		reply(w, nil, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiLink(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := s.File().User(name); !ok {
		reply(w, nil, notFound(name))
		return
	}
	link, err := s.UserLink(name)
	reply(w, map[string]string{"link": link}, err)
}

// What follows is what the API does, for the API and for a program that
// changes a server's users where the server is not running.

// Routing is the server's routing; one with no rules and no outbounds, where
// everything is reached directly, if it has none.
func (s *Server) Routing() Routing {
	if r := s.File().Routing; r != nil {
		return *r
	}
	return Routing{}
}

// SetRouting takes r as the server's routing, writes it to the file and
// takes it into use; an empty routing removes it.
func (s *Server) SetRouting(r Routing) error {
	var next *Routing
	if !r.Plain() {
		next = &r
	}
	if err := next.Validate(); err != nil {
		return badRequest("%v", err)
	}
	if next != nil {
		if _, err := newRoutes(next, s.dir, nil); err != nil { // its lists can be read
			return badRequest("%v", err)
		}
	}
	_, err := s.change(func(f *File) error {
		if next != nil && f.Exit.Mode == ModePipe {
			return badRequest("routing: in pipe mode every stream goes to the upstream")
		}
		f.Routing = next
		return nil
	})
	return err
}

// CDN is what links give their clients of how the ways through a CDN begin.
func (s *Server) CDN() hellos.Given { return s.File().CDN }

// SetCDN has links give g from now on, and writes it to the file: clients that
// are connected are given it with the server's ways, as they ask for those.
func (s *Server) SetCDN(g hellos.Given) error {
	if err := g.Validate(); err != nil {
		return badRequest("%v", err)
	}
	_, err := s.change(func(f *File) error {
		f.CDN = g
		return nil
	})
	return err
}

// Firsts is what clients send ahead of the ways over UDP that are to begin so.
func (s *Server) Firsts() firsts.Given {
	if g := s.File().Firsts; g != nil {
		return *g
	}
	return firsts.Given{}
}

// SetFirsts has clients send what g says from now on, and writes it to the file: each is
// told as it next connects, or asks.
func (s *Server) SetFirsts(g firsts.Given) error {
	if err := g.Validate(); err != nil {
		return badRequest("%v", err)
	}
	_, err := s.change(func(f *File) error {
		if f.Firsts = &g; g.Empty() {
			f.Firsts = nil
		}
		return nil
	})
	if err == nil {
		s.hints.renew() // what was tried with other texts counts no more
	}
	return err
}

// Learn is whether the server's clients learn how much a network lets a connection carry
// before it stops it, "auto" or "off" (File.Learn).
type Learn struct {
	Learn string `json:"learn"`
}

// Learn is what holds now.
func (s *Server) Learn() Learn {
	if s.File().Learn == config.LearnOff {
		return Learn{config.LearnOff}
	}
	return Learn{config.LearnAuto}
}

// SetLearn has clients go by l from now on, and writes it to the file: each is told as it
// next connects.
func (s *Server) SetLearn(l Learn) error {
	switch l.Learn {
	case config.LearnAuto:
		l.Learn = ""
	case config.LearnOff:
	default:
		return badRequest("learn: %q: want auto or off", l.Learn)
	}
	_, err := s.change(func(f *File) error {
		f.Learn = l.Learn
		return nil
	})
	return err
}

// checkKey checks a user's private key given in hexadecimal.
func checkKey(key string) error {
	k, err := noise.ParseKey(strings.TrimSpace(key))
	if err != nil {
		return badRequest("key: %v", err)
	}
	if _, err := noise.PublicKey(k); err != nil {
		return badRequest("key: %v", err)
	}
	return nil
}

// view shows a user with what they have used, and who of theirs is on.
func (s *Server) view(u User, usage map[string]Usage, online map[string][]Online) UserView {
	use := usage[u.Name]
	exp, _ := ParseExpires(u.Expires)
	v := UserView{
		Name: u.Name, Quota: int64(u.Quota), Up: use.Up, Down: use.Down, Used: use.Up + use.Down,
		Expires: u.Expires, ExpiresAt: exp, Disabled: u.Disabled, Note: u.Note, Sessions: use.Sessions,
		Devices: u.Devices, Online: online[u.Name], Hide: u.Hide, Blocked: u.Blocked, State: "active",
		LastOnline: s.book.lastOnline(u.Name),
	}
	switch {
	case u.Disabled:
		v.State = "disabled"
	case !exp.IsZero() && !s.now().Before(exp):
		v.State = "expired"
	case u.Quota > 0 && v.Used >= int64(u.Quota):
		v.State = "used up"
	}
	return v
}

// Status returns the server's totals.
func (s *Server) Status() StatusView {
	f := s.File()
	usage := s.book.usage()
	st := StatusView{Version: s.version, Since: s.since, PublicKey: noise.FormatKey(s.public), Users: len(f.Users)}
	for name, u := range usage {
		st.Sessions += u.Sessions
		st.Up += u.Up
		st.Down += u.Down
		if name == KeylessName && (f.Keyless || u.Up+u.Down > 0) {
			st.Keyless = &u
		}
	}
	for i, in := range f.Inbounds {
		if !in.Disabled {
			w := s.wayView(f, i)
			st.Inbounds = append(st.Inbounds, InboundView{Type: in.Type, Listen: in.listen(), Name: in.Name, Zone: in.Zone, N: w.N, State: w.State, Error: w.Error})
		}
	}
	st.Address = f.Host()
	st.Panel = f.Panel
	st.Updater = s.Update().Can
	return st
}

// Users returns every user, with what each has used.
func (s *Server) Users() []UserView {
	f := s.File()
	usage, online, shared := s.book.usage(), s.book.online(), s.book.shared()
	views := make([]UserView, 0, len(f.Users))
	for _, u := range f.Users {
		v := s.view(u, usage, online)
		if sh, ok := shared[u.Name]; ok {
			v.Shared = &sh
		}
		views = append(views, v)
	}
	return views
}

// User returns one user, with what they have used and their link.
func (s *Server) User(name string) (UserView, error) {
	u, ok := s.File().User(name)
	if !ok {
		return UserView{}, notFound(name)
	}
	v := s.view(u, s.book.usage(), s.book.online())
	if sh, ok := s.book.shared()[name]; ok {
		v.Shared = &sh
	}
	link, err := s.UserLink(name)
	if err != nil && !errors.Is(err, ErrNoWay) {
		return UserView{}, err
	}
	v.Link = link
	return v, nil
}

// AddUser adds a user with a new key, writes the file, and returns the
// user with their link.
func (s *Server) AddUser(req NewUserRequest) (UserView, error) {
	u, err := s.newUser(req)
	if err != nil {
		return UserView{}, err
	}
	_, err = s.change(func(f *File) error {
		if _, ok := f.User(u.Name); ok {
			return &apiError{http.StatusConflict, fmt.Sprintf("there is a user %q already", u.Name), ErrUserExists}
		}
		f.Users = append(f.Users, u)
		return nil
	})
	if err != nil {
		return UserView{}, err
	}
	s.log.Info("user added", "user", u.Name)
	return s.User(u.Name)
}

// newUser is the user req asks for, checked.
func (s *Server) newUser(req NewUserRequest) (User, error) {
	u, err := NewUser(req.Name)
	if err != nil {
		return User{}, err
	}
	if req.Days < 0 || (req.Days > 0 && req.Expires != "") {
		return User{}, badRequest("give days or expires, not both, and days not below zero")
	}
	if _, err := ParseExpires(req.Expires); err != nil {
		return User{}, badRequest("expires: %v", err)
	}
	if req.Quota < 0 {
		return User{}, badRequest("quota below zero")
	}
	if req.Devices < 0 {
		return User{}, badRequest("devices below zero")
	}
	hide, err := checkHide(req.Hide)
	if err != nil {
		return User{}, badRequest("%v", err)
	}
	u.Hide = hide
	if u.Blocked, err = checkBlocked(req.Blocked); err != nil {
		return User{}, badRequest("%v", err)
	}
	if req.Key != "" {
		if err := checkKey(req.Key); err != nil {
			return User{}, err
		}
		u.Key = strings.ToLower(strings.TrimSpace(req.Key))
	}
	u.Quota, u.Expires, u.Note, u.Devices = req.Quota, strings.TrimSpace(req.Expires), req.Note, req.Devices
	if req.Days > 0 {
		u.Expires = expiresAfter(time.Time{}, s.now(), req.Days)
	}
	return u, nil
}

// ChangeUser changes a user, writes the file, and returns the user.
func (s *Server) ChangeUser(name string, req ChangeUserRequest) (UserView, error) {
	if req.AddDays < 0 || (req.AddDays > 0 && req.Expires != nil) {
		return UserView{}, badRequest("give add_days or expires, not both, and add_days not below zero")
	}
	_, err := s.change(func(f *File) error {
		i := slices.IndexFunc(f.Users, func(u User) bool { return u.Name == name })
		if i < 0 {
			return notFound(name)
		}
		return ChangeUser(&f.Users[i], req, s.now())
	})
	if err != nil {
		return UserView{}, err
	}
	if req.Reset {
		s.book.reset(name)
	}
	s.log.Info("user changed", "user", name)
	return s.User(name)
}

// ChangeUser applies a change to a user, as of now. Reset is left to the
// caller: what a user has used is not in the file.
func ChangeUser(u *User, req ChangeUserRequest, now time.Time) error {
	if req.Quota != nil {
		if *req.Quota < 0 {
			return badRequest("quota below zero")
		}
		u.Quota = *req.Quota
	}
	if req.Expires != nil {
		if _, err := ParseExpires(*req.Expires); err != nil {
			return badRequest("expires: %v", err)
		}
		u.Expires = strings.TrimSpace(*req.Expires)
	}
	if req.AddDays > 0 {
		cur, err := ParseExpires(u.Expires)
		if err != nil {
			return err
		}
		if cur.IsZero() {
			cur = now
		}
		u.Expires = expiresAfter(cur, now, req.AddDays)
	}
	if req.Disabled != nil {
		u.Disabled = *req.Disabled
	}
	if req.Note != nil {
		u.Note = *req.Note
	}
	if req.Devices != nil {
		if *req.Devices < 0 {
			return badRequest("devices below zero")
		}
		u.Devices = *req.Devices
	}
	if req.Hide != nil {
		hide, err := checkHide(*req.Hide)
		if err != nil {
			return badRequest("%v", err)
		}
		u.Hide = hide
	}
	if req.Blocked != nil {
		blocked, err := checkBlocked(*req.Blocked)
		if err != nil {
			return badRequest("%v", err)
		}
		u.Blocked = blocked
	}
	if req.Key != "" {
		if req.NewKey {
			return badRequest("give key or new_key, not both")
		}
		if err := checkKey(req.Key); err != nil {
			return err
		}
		u.Key = strings.ToLower(strings.TrimSpace(req.Key))
	}
	if req.NewKey {
		n, err := NewUser(u.Name)
		if err != nil {
			return err
		}
		u.Key = n.Key
	}
	return nil
}

// DeleteUser removes a user and writes the file.
func (s *Server) DeleteUser(name string) error {
	_, err := s.change(func(f *File) error {
		i := slices.IndexFunc(f.Users, func(u User) bool { return u.Name == name })
		if i < 0 {
			return notFound(name)
		}
		f.Users = slices.Delete(f.Users, i, i+1)
		return nil
	})
	if err == nil {
		s.log.Info("user removed", "user", name)
	}
	return err
}

// SaveState writes what users have used to the state file now.
func (s *Server) SaveState() error {
	s.book.changed.Store(true)
	return s.book.save(s.File().statePath(s.dir))
}
