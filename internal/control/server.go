// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/provision"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/version"
	"github.com/iprodev/novracore/internal/warp"
	"github.com/iprodev/novracore/internal/warp/places"
)

// maxMessage is the longest line a peer may send: profiles are small, and
// a peer that sends more is not one of ours.
const maxMessage = 1 << 20

// Server answers the control API for one engine and one store. Without an
// engine it answers for the store alone: profiles and settings can be
// looked after while no engine runs.
type Server struct {
	Engine *engine.Engine
	Store  *store.Store
	// Version is the program's, for engine.status.
	Version string
	Logger  *slog.Logger
	// WARP is the API warp.register registers devices with; nil means
	// Cloudflare's.
	WARP *warp.Client
	// Admit, if set, is asked about every connection whether it may use
	// the API, and what it may do there; an error refuses it, and is what
	// it is told. Without it every connection may do everything, and the
	// socket's permissions decide who connects.
	Admit func(net.Conn) (Access, error)
	// Agent is what the engine calls itself when it fetches a page and
	// the settings name nothing else: the app and its version, as
	// "Novra/1.2.3 (android)", for a panel to see; "Novra" if empty.
	Agent string

	// due wakes KeepSubscriptions: a page is to be fetched now.
	dueOnce sync.Once
	due     chan struct{}
	// icons wakes keepIcons.
	iconsOnce sync.Once
	icons     chan struct{}
}

// Access is what a connection may do.
type Access int

const (
	// AccessAll is everything: the engine's own user's, or root's.
	AccessAll Access = iota
	// AccessUser is everything but naming files for the engine to read,
	// which an engine that runs as root would read with root's rights.
	AccessUser
)

func (s *Server) logger() *slog.Logger {
	if s.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Logger
}

// Listen opens the control socket at path. A socket file that nobody
// answers on is one a run that ended badly left behind, and is replaced;
// one that is answered belongs to an engine that is running.
func Listen(path string) (net.Listener, error) {
	if len(path) > 100 {
		return nil, fmt.Errorf("control: the socket's path has %d characters, more than a system takes (about 100): %s", len(path), path)
	}
	if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
		conn.Close()
		return nil, fmt.Errorf("control: an engine is already running on %s", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("control: %w", err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	// The directory is the owner's already; this is for one that is not.
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, fmt.Errorf("control: %w", err)
	}
	return ln, nil
}

// Serve answers connections until ctx is done or the listener fails, then
// closes the listener and waits for the connections to end.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.Logger == nil {
		s.Logger = slog.New(slog.DiscardHandler)
	}
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serve(ctx, conn)
		}()
	}
}

// peer is one connection.
type peer struct {
	conn net.Conn
	mu   sync.Mutex // serialises writes
}

func (p *peer) write(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err = p.conn.Write(append(raw, '\n'))
	return err
}

func (s *Server) serve(ctx context.Context, conn net.Conn) {
	// When this returns, in this order: the connection is closed, which
	// ends a forwarder that is writing; the context is cancelled, which
	// ends one that is waiting; and then the forwarder is waited for.
	ctx, cancel := context.WithCancel(ctx)
	var subscription sync.WaitGroup
	defer subscription.Wait()
	defer cancel()
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	p := &peer{conn: conn}
	subscribed := false
	access, refused := AccessAll, error(nil)
	if s.Admit != nil {
		if access, refused = s.Admit(conn); refused != nil {
			s.logger().Warn("a connection to the control socket was refused", "err", refused)
		}
	}

	lines := bufio.NewScanner(conn)
	lines.Buffer(make([]byte, 0, 64<<10), maxMessage)
	for lines.Scan() {
		line := bytes.TrimSpace(lines.Bytes())
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			p.write(response{Version: "2.0", ID: json.RawMessage("null"), Error: &Error{Code: CodeParse, Message: "not JSON: " + err.Error()}})
			continue
		}
		id := req.ID
		if id == nil {
			id = json.RawMessage("null")
		}
		if refused != nil {
			// The first thing it asks is answered with why not, and
			// that is all.
			p.write(response{Version: "2.0", ID: id, Error: &Error{Code: CodeNotAllowed, Message: refused.Error()}})
			return
		}
		if req.Version != "2.0" || req.Method == "" {
			p.write(response{Version: "2.0", ID: id, Error: &Error{Code: CodeInvalidRequest, Message: "not a JSON-RPC 2.0 request"}})
			continue
		}
		var result any
		var err error
		if req.Method == MethodSubscribe {
			if !subscribed {
				subscribed = true
				// Subscribed before the answer goes out, so that
				// nothing falls between the two; the answer is the
				// state at that moment.
				sub := s.Engine.Subscribe()
				subscription.Add(1)
				go func() {
					defer subscription.Done()
					defer sub.Cancel()
					s.forward(ctx, p, sub)
				}()
			}
			result = s.status()
		} else {
			result, err = s.call(ctx, access, req.Method, req.Params)
		}
		if req.ID == nil {
			continue // a notification: no answer is wanted
		}
		resp := response{Version: "2.0", ID: req.ID, Result: result}
		if err != nil {
			resp.Result, resp.Error = nil, errorOf(err)
		} else if result == nil {
			resp.Result = struct{}{}
		}
		if p.write(resp) != nil {
			return
		}
	}
	if errors.Is(lines.Err(), bufio.ErrTooLong) {
		p.write(response{Version: "2.0", ID: json.RawMessage("null"), Error: &Error{Code: CodeInvalidRequest, Message: "the message is too long"}})
	}
}

// forward sends a subscription's updates to a peer as notifications.
func (s *Server) forward(ctx context.Context, p *peer, sub *engine.Subscription) {
	for {
		select {
		case u, ok := <-sub.C:
			if !ok {
				return
			}
			if p.write(struct {
				Version string        `json:"jsonrpc"`
				Method  string        `json:"method"`
				Params  engine.Update `json:"params"`
			}{"2.0", NotificationEvent, u}) != nil {
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) status() StatusResult {
	return StatusResult{Status: s.Engine.Status(), Version: s.Version, Kernel: version.Kernel()}
}

// errNoEngine is the answer to what needs an engine where there is none.
var errNoEngine = &Error{Code: CodeStopped, Message: "no engine is running"}

// Call runs one method in this process, with its parameters as JSON, and
// returns its result. It is the API without the socket, for a program
// that has the engine or the store in its own process.
func (s *Server) Call(ctx context.Context, method string, params json.RawMessage) (any, error) {
	result, err := s.call(ctx, AccessAll, method, params)
	if err != nil {
		return nil, errorOf(err)
	}
	return result, nil
}

// decode reads a method's parameters, refusing fields it does not have.
func decode(raw json.RawMessage, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return invalidParams("the parameters: %v", err)
	}
	return nil
}

// call runs one method, for a peer with this access.
func (s *Server) call(ctx context.Context, access Access, method string, params json.RawMessage) (any, error) {
	if s.Engine == nil {
		switch method {
		case MethodStatus, MethodConnect, MethodDisconnect, MethodSubscribe, MethodCheck, MethodScanStart, MethodScanCancel, MethodSpeed, MethodFaster, MethodResolvers, MethodCDNScan, MethodCDNCancel, MethodCDNNow, MethodWARPNow:
			return nil, errNoEngine
		}
	}
	switch method {
	case MethodStatus:
		return s.status(), nil

	case MethodConnect:
		var p ConnectParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		profile, err := s.Store.Profile(p.Profile)
		if err != nil {
			return nil, err
		}
		settings, err := s.Store.Settings()
		if err != nil {
			return nil, err
		}
		others, err := engine.Others(settings.Routing, profile.ID, s.Store.Profile)
		if err != nil {
			return nil, config.InvalidSettings("routing: %v", err)
		}
		first := ""
		if p.Way != nil {
			if *p.Way < 0 || *p.Way >= len(profile.Chains) || profile.Chains[*p.Way].Off {
				return nil, invalidParams("way: the profile has no way %d that is on", *p.Way)
			}
			first = profile.Chains[*p.Way].Digest()
		}
		return nil, s.Engine.Connect(ctx, profile, settings, engine.ConnectOptions{KeepTrying: p.KeepTrying, Others: others, First: first})

	case MethodCheck:
		s.Engine.Check()
		return nil, nil

	case MethodResolvers:
		if err := decode(params, &struct{}{}); err != nil {
			return nil, err
		}
		return ResolversResult{Resolvers: s.Engine.Resolvers()}, nil

	case MethodSpeed:
		var p SpeedParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		r, err := s.Engine.Speed(ctx, engine.SpeedOptions{URL: p.URL})
		if errors.Is(err, engine.ErrSpeedURL) {
			return nil, invalidParams("url: %v", err)
		}
		return r, err

	case MethodFaster:
		if err := decode(params, &struct{}{}); err != nil {
			return nil, err
		}
		return s.Engine.Faster(ctx)

	case MethodDisconnect:
		var p DisconnectParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if p.By != "" {
			by, ok := askedBy[p.By]
			if !ok {
				return nil, invalidParams("by: %q is none of app, notification, tile and phone", p.By)
			}
			if state := s.Engine.Status().State; state != engine.StateIdle {
				s.logger().Info("disconnecting", "asked by", by, "while", state.String())
			}
		}
		err := s.Engine.Disconnect(ctx)
		if errors.Is(err, engine.ErrInvalidTransition) && s.Engine.Status().State == engine.StateIdle {
			// Asked to be down, and down: that is no failure.
			err = nil
		}
		return nil, err

	case MethodProfilesList:
		profiles, err := s.Store.Profiles()
		if err != nil {
			return nil, err
		}
		subs := s.Store.Subscriptions()
		out := make([]ProfileSummary, 0, len(profiles))
		for _, p := range profiles {
			sum := Summary(p)
			sum.Subscription = s.viewOf(subs[p.ID])
			if s.Engine != nil {
				sum.Unwritten = s.Engine.Unwritten(p.Chains)
			}
			out = append(out, sum)
		}
		return out, nil

	case MethodReleasesLatest:
		var p ReleaseParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.latest(ctx, p)

	case MethodProfilesRefresh:
		var p IDParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.refresh(ctx, p.ID)

	case MethodProfilesPing:
		var p PingParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.ping(ctx, p)

	case MethodAddress:
		if err := decode(params, &struct{}{}); err != nil {
			return nil, err
		}
		a, err := s.Engine.Address(ctx)
		if errors.Is(err, engine.ErrNotConnected) {
			return nil, &Error{Code: CodeInvalidState, Message: "not connected"}
		}
		return a, err

	case MethodSubscriptionsSet:
		var p SubscriptionParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.setSubscription(ctx, p)

	case MethodBackupExport:
		if err := decode(params, &struct{}{}); err != nil {
			return nil, err
		}
		return s.exportBackup()

	case MethodBackupImport:
		var p BackupImportParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.importBackup(access, p)

	case MethodSubscriptionsIcon:
		var p IconParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.icon(p)

	case MethodSubscriptionsDelete:
		var p SubscriptionURLParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return nil, s.deleteSubscription(p)

	case MethodProfilesGet:
		var p IDParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		return s.Store.Profile(p.ID)

	case MethodProfilesPut:
		var p PutParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if err := s.Store.PutProfile(p.Profile, p.Replace); err != nil {
			return nil, err
		}
		return ImportResult{ID: p.Profile.ID, Name: p.Profile.Name}, nil

	case MethodProfilesDelete:
		var p IDParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		defer s.lookForIcons()
		return nil, s.Store.DeleteProfile(p.ID)

	case MethodProfilesImport:
		var p ImportParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if p.URL != "" {
			return s.importURL(ctx, p)
		}
		link, err := config.DecodePageLink(p.Link)
		if err != nil {
			return nil, &Error{Code: CodeInvalid, Message: err.Error()}
		}
		if link.Page != "" {
			return s.importPage(link, p)
		}
		profile := link.Profiles[0]
		if p.ID != "" {
			profile.ID = p.ID
		}
		if !p.Replace {
			if profile.ID, err = s.Store.FreeID(profile.ID); err != nil {
				return nil, err
			}
		}
		if err := s.Store.PutProfile(profile, p.Replace); err != nil {
			return nil, err
		}
		return ImportResult{ID: profile.ID, Name: profile.Name}, nil

	case MethodProfilesLink:
		var p IDParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		profile, err := s.Store.Profile(p.ID)
		if err != nil {
			return nil, err
		}
		// For a person to copy, or as a QR code: packed closer.
		link, err := config.EncodeShortLink(profile)
		if err != nil {
			return nil, err
		}
		return LinkResult{Link: link}, nil

	case MethodWARPRegister:
		// Registering accepts Cloudflare's terms of service for WARP:
		// whoever calls this has said so to whoever asked.
		var p WARPParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		client := s.WARP
		if client == nil && s.Engine != nil {
			var of []config.Chain
			if profiles, err := s.Store.Profiles(); err == nil {
				for _, p := range profiles {
					of = append(of, p.Chains...)
				}
			}
			c := s.Engine.WARPClient(of...)
			client = &c
		}
		profile, err := provision.WARP(ctx, provision.WARPOptions{
			Client: client, Name: p.Name, MASQUEFirst: p.MASQUEFirst,
			Note: func(text string) { s.logger().Warn(text) },
		})
		if err != nil {
			return nil, err
		}
		if profile.ID, err = s.Store.FreeID(profile.ID); err != nil {
			return nil, err
		}
		if err := s.Store.PutProfile(profile, false); err != nil {
			return nil, err
		}
		return ImportResult{ID: profile.ID, Name: profile.Name}, nil

	case MethodScanStart:
		var p ScanParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		profile, err := s.Store.Profile(p.Profile)
		if err != nil {
			return nil, err
		}
		settings, err := s.Store.Settings()
		if err != nil {
			return nil, err
		}
		o := engine.ScanOptions{Chain: -1}
		if p.Chain != nil {
			o.Chain = *p.Chain
		}
		if p.Keep {
			o.Done = func(chain int, found []string) { s.keepFound(profile, chain, found) }
		}
		switch err := s.Engine.Scan(profile, settings, o); {
		case errors.Is(err, engine.ErrNoDNS):
			return nil, &Error{Code: CodeInvalid, Message: err.Error()}
		case errors.Is(err, engine.ErrScanning):
			return nil, &Error{Code: CodeInvalidState, Message: err.Error()}
		case err != nil:
			return nil, err
		}
		return nil, nil

	case MethodScanCancel:
		s.Engine.CancelScan()
		return nil, nil

	case MethodCDNScan:
		var p CDNScanParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if p.Tries < 0 || p.Tries > engine.MaxCDNTries || p.Want < 0 || p.Want > 32 || len(p.Ranges) > 64 {
			return nil, &Error{Code: CodeInvalid, Message: fmt.Sprintf("tries: 0 to %d; want: 0 to 32; ranges: at most 64", engine.MaxCDNTries)}
		}
		profile, err := s.Store.Profile(p.Profile)
		if err != nil {
			return nil, err
		}
		o := engine.CDNScanOptions{Chain: -1, Ranges: p.Ranges, Tries: p.Tries, Want: p.Want}
		if p.Chain != nil {
			o.Chain = *p.Chain
		}
		if p.Keep {
			o.Done = func(_ int, found []string) { s.keepCDN(found) }
		}
		switch err := s.Engine.ScanCDN(profile, o); {
		case errors.Is(err, engine.ErrNoCDN):
			return nil, &Error{Code: CodeInvalid, Message: err.Error()}
		case errors.Is(err, engine.ErrCDNScanning):
			return nil, &Error{Code: CodeInvalidState, Message: err.Error()}
		case err != nil:
			return nil, &Error{Code: CodeInvalid, Message: err.Error()}
		}
		return nil, nil

	case MethodCDNCancel:
		s.Engine.CancelCDNScan()
		return nil, nil

	case MethodCDNNow:
		var p IDParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		profile, err := s.Store.Profile(p.ID)
		if err != nil {
			return nil, err
		}
		view := CDNView{Servers: s.Engine.CDNNow(profile), Initial: hellos.Initial(), Decoys: engine.Decoys(), Disorders: engine.Disorders()}
		if view.Servers == nil {
			view.Servers = []engine.CDNNow{}
		}
		return view, nil

	case MethodWARPNow:
		if err := decode(params, &struct{}{}); err != nil {
			return nil, err
		}
		return WARPView{Now: s.Engine.WARPNow(), Initial: places.Initial()}, nil

	case MethodFirstsCheck:
		var p FirstsParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		var res FirstsResult
		if err := firsts.Check(p.Firsts); err != nil {
			errors.As(err, &res.Wrong)
			res.Error = err.Error()
		}
		return res, nil

	case MethodRoutingImport, MethodRoutingCheck, MethodGeoInfo, MethodGeoUpdate, MethodGeoReset:
		return s.routingCall(ctx, method, params)

	case MethodSettingsGet:
		return s.Store.Settings()

	case MethodSettingsPut:
		var p SettingsParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if access != AccessAll {
			// The files of the user's lists are read by the engine,
			// which may be root: whoever names them has to be root too.
			// Sending back the lists there are is no naming.
			current, err := s.Store.Settings()
			if err != nil {
				return nil, err
			}
			if !maps.Equal(current.Routing.Lists, p.Settings.Routing.Lists) {
				return nil, &Error{Code: CodeNotAllowed, Message: "routing.lists: the engine reads these files with its own rights, so only its own user or root may name them"}
			}
		}
		if err := s.Store.PutSettings(p.Settings); err != nil {
			return nil, err
		}
		if s.Engine != nil {
			// The resolvers left out and the user's own are taken
			// at once by the chains over DNS that are connected.
			s.Engine.ApplyDNSTunnel(p.Settings.DNSTunnel)
			// The device's browser, for the ways built from now on.
			s.Engine.ApplyBrowser(p.Settings.Ways)
			s.Engine.ApplyCDN(p.Settings.CDN)
			s.Engine.ApplyWARP(p.Settings.WARP)
			s.Engine.ApplyWays(p.Settings.Ways)
			// And the log is kept at the level asked for from now on.
			s.Engine.SetLogLevel(p.Settings.Log.Level)
			// The proxies of a connection there is open and close now, and it goes on. Where
			// one cannot listen, the settings are kept all the same, and this says so.
			if err := s.Engine.ApplyProxies(ctx, p.Settings); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	return nil, &Error{Code: CodeNoMethod, Message: fmt.Sprintf("there is no method %q", method)}
}

// maxKept is how many resolvers a chain is left with once what searches
// found was put into it, unless it came with more.
const maxKept = 24

// keepFound puts the resolvers a search found into a chain of a stored
// profile, before the chain's own, at most maxKept in all, and carries
// what was remembered of the chain over to it. A profile whose chain was
// changed since the search began, or that was removed, is left as it is.
// keepCDN puts addresses a search of a CDN found first in the user's own
// (cdn.addresses), and has the engine take them.
func (s *Server) keepCDN(found []string) {
	settings, err := s.Store.Settings()
	if err != nil {
		return
	}
	list := slices.Clone(found)
	for _, a := range settings.CDN.Addresses {
		if !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	settings.CDN.Addresses = list[:min(len(list), config.MaxCDNAddresses)]
	if err := s.Store.PutSettings(settings); err != nil {
		return
	}
	s.Engine.ApplyCDN(settings.CDN)
}

func (s *Server) keepFound(searched config.Profile, chain int, found []string) {
	id := searched.ID
	p, err := s.Store.Profile(id)
	if err != nil || chain >= len(p.Chains) || p.Chains[chain].Digest() != searched.Chains[chain].Digest() {
		return
	}
	t, err := discover.TunnelOf(p.Chains[chain])
	if err != nil {
		return
	}
	old := p.Chains[chain].Digest()
	resolvers := discover.Merge(found, t.Resolvers)
	if len(resolvers) > maxKept {
		// The resolvers searches put in before go, the oldest first;
		// those the profile came with stay.
		before := s.Store.FoundAnywhere(id, old)
		now := map[string]bool{}
		for _, r := range found {
			now[r] = true
		}
		for k := len(resolvers) - 1; k >= 0 && len(resolvers) > maxKept; k-- {
			if before[resolvers[k]] && !now[resolvers[k]] {
				resolvers = append(resolvers[:k], resolvers[k+1:]...)
			}
		}
	}
	c, err := discover.WithResolvers(p.Chains[chain], resolvers)
	if err != nil {
		return
	}
	p.Chains[chain] = c
	if err := s.Store.PutProfile(p, true); err != nil {
		s.logger().Warn("the resolvers found could not be put into the profile", "profile", id, "err", err)
		return
	}
	// What was remembered of the chain goes with it.
	if err := s.Store.RenameChain(id, old, c.Digest()); err != nil {
		s.logger().Debug("what was remembered of the chain could not be carried over", "profile", id, "err", err)
	}
	s.logger().Info("the resolvers found were put into the profile", "profile", id, "chain", chain, "found", len(found))
}

// Summary returns what a profile is called and made of.
func Summary(p config.Profile) ProfileSummary {
	out := ProfileSummary{ID: p.ID, Name: p.Name, Servers: p.Servers()}
	for i, c := range p.Chains {
		out.Chains = append(out.Chains, c.Stages())
		if c.Off {
			out.Off = append(out.Off, i)
		}
	}
	return out
}
