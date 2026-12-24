// SPDX-License-Identifier: AGPL-3.0-or-later

// Package mobile is the engine as an app has it: in the app's own
// process, behind a few calls that gomobile can carry over to Kotlin.
//
// There is one API, the control API (docs/control-api.md). The app calls
// its methods through Service.Call, with parameters and results as JSON,
// and is told the engine's events through Host.Event. What only the app
// can do, it does for the engine through Host: the system gives a tunnel
// device to a VpnService and to nobody else.
//
// Only types gomobile can carry appear here: strings, numbers, and
// interfaces made of them.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/control"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/hostrtc"
	"github.com/iprodev/novracore/internal/hostweb"
	"github.com/iprodev/novracore/internal/platform"
	"github.com/iprodev/novracore/internal/redact"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/tundev"
	"github.com/iprodev/novracore/internal/version"
)

// Host is what the app does for the engine.
type Host interface {
	// OpenTun asks for a tunnel device that takes the system's traffic,
	// with these addresses of its own (as prefixes), this resolver for
	// applications to ask, and packets of at most mtu bytes. It returns
	// the device's file descriptor, which is the engine's from then on:
	// the engine closes it, and closing it takes the device away. The
	// app keeps its own traffic out of the device.
	OpenTun(name string, mtu int, address4, address6, dns string) (int, error)
	// Resolvers returns the DNS servers of the network the phone is on,
	// as addresses with commas between; empty if it cannot tell.
	Resolvers() string
	// Network names the network the phone is on, where the phone knows it
	// better than its address does: a mobile network by its operator
	// ("mobile 432-11", country and network codes), whose addresses
	// change from one connection to the next. Empty for the engine to
	// name it by the address the phone has on it.
	Network() string
	// Event is told each event of the engine, as the JSON object the
	// control API's events.subscribe sends: {"status": ...} for a change
	// of state, {"log": ...} for a line of the log. It must not block.
	Event(event string)
}

// The device the app is asked for. The addresses are from blocks nothing
// else should be using; the resolver is an address inside the device's
// own network, and every DNS query that comes into the device is answered
// by the engine whomever it was for.
const (
	tunAddress4 = "198.18.110.1/30"
	tunAddress6 = "fd6e:6f76:7261::1/126"
	tunResolver = "198.18.110.2"
)

// Web is a web stack of the app's own, a browser's: Chrome's network
// stack (Cronet), on Android. The XHTTP ways whose server needs no pin
// make their requests with it (settings ways.browser), so that what goes
// on the wire is the browser's in every byte, not an imitation of it.
// The app gives it with Service.SetWeb, and tells what comes back with
// Service.WebResponse, WebData and WebEnd.
type Web interface {
	// Request starts a request, named id in what follows: method, the
	// whole url, its headers as lines "Name: value", and its body (empty
	// for none). Address, if not empty, is where to connect, host:port,
	// in place of where the url's name resolves to; the certificate is
	// still checked for the url's name, or its address. HTTP3 asks for
	// HTTP/3, where UDP gets through, TCP where not, as the browser does
	// with a site that offers it. It must not block.
	Request(id int64, method, url, address, headers string, body []byte, http3 bool) error
	// Cancel stops a request that has not ended.
	Cancel(id int64)
}

// WebRTC is a WebRTC of the app's own, a browser's: a WebView that has
// loaded WebRTCPage, on Android. The WebRTC ways open their data channels
// with it (settings ways.browser), so that every packet is the browser's,
// not an imitation of it. The app hands the page a port (by posting it
// "novra" with the port), gives it with Service.SetWebRTC, and passes
// messages on: what Post is given to the page's port, what the page
// posts to Service.WebRTCTold.
type WebRTC interface {
	// Post posts a message to the page. It must not block.
	Post(message string) error
}

// WebRTCPage is the page the app's WebView loads for WebRTC.
func WebRTCPage() string { return hostrtc.Page() }

// Service is a running engine with its store.
type Service struct {
	server *control.Server
	engine *engine.Engine
	cancel context.CancelFunc
	done   sync.WaitGroup
	web    atomic.Pointer[hostweb.Bridge]
	rtc    atomic.Pointer[hostrtc.Port]
}

// SetWebRTC gives the engine the app's WebRTC, for the ways built from
// now on; nil takes it away.
func (s *Service) SetWebRTC(rtc WebRTC) {
	if rtc == nil {
		s.rtc.Store(nil)
		return
	}
	p := hostrtc.NewPort(rtc.Post)
	if s.engine != nil {
		p.Bridge.Logger = s.engine.Logger().With("component", "webrtc")
	}
	s.rtc.Store(p)
}

// WebRTCGone tells that the WebRTC page is gone (its WebView's renderer
// ended): the channels it had end.
func (s *Service) WebRTCGone() {
	if p := s.rtc.Load(); p != nil {
		p.Bridge.Gone("the WebView's WebRTC is gone")
	}
}

// WebRTCTold takes a message the WebRTC page posted.
func (s *Service) WebRTCTold(message string) {
	if p := s.rtc.Load(); p != nil {
		p.Told(message)
	}
}

// SetWeb gives the engine the app's web stack, for the ways built from
// now on; nil takes it away.
func (s *Service) SetWeb(web Web) {
	if web == nil {
		s.web.Store(nil)
		return
	}
	s.web.Store(hostweb.New(web))
}

// WebResponse tells the answer to request id: its status, and its
// headers as lines "Name: value".
func (s *Service) WebResponse(id int64, status int, headers string) {
	if b := s.web.Load(); b != nil {
		b.Response(id, status, headers)
	}
}

// WebData gives what came of request id's body. It returns once the
// engine has taken it: the app reads on then, so a body comes no faster
// than it is used.
func (s *Service) WebData(id int64, data []byte) {
	if b := s.web.Load(); b != nil {
		// What gomobile gives is the app's own array, good only for the
		// call: the engine reads it after.
		b.Data(id, append([]byte(nil), data...))
	}
}

// WebEnd tells that request id ended: whole, if failure is empty, else
// why not.
func (s *Service) WebEnd(id int64, failure string) {
	if b := s.web.Load(); b != nil {
		b.End(id, failure)
	}
}

// Version returns the version of the engine.
func Version() string { return version.String("novra") }

var agent struct {
	sync.Mutex
	name string
}

// SetAgent sets what the engine calls itself when it fetches a page, as
// "Novra/1.2.3 (android)", for a panel to see which app fetches: called
// before Start.
func SetAgent(name string) {
	agent.Lock()
	agent.name = strings.TrimSpace(name)
	agent.Unlock()
}

// Start runs an engine whose profiles, settings and memory are kept in
// dir, a directory of the app's own.
func Start(dir string, host Host) (*Service, error) {
	return start(dir, host, builtin.Registry())
}

func start(dir string, host Host, registry *transport.Registry) (*Service, error) {
	if host == nil {
		return nil, errors.New("mobile: no host")
	}
	st, err := store.Open(dir)
	if err != nil {
		return nil, err
	}
	// An app's defaults are not a command line's: the whole phone goes
	// through the tunnel device, and no proxy listens unless asked for.
	if !st.HasSettings() {
		settings := config.DefaultSettings()
		settings.TUN.Enabled = true
		settings.SOCKS5.Listen = config.SOCKS5Off
		if err := st.PutSettings(settings); err != nil {
			return nil, err
		}
	}
	// What the engine logs goes to the app's own log as well, where a
	// developer's tools show it.
	log := slog.New(redact.NewHandler(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	// The device's name, the same from run to run, for a server that
	// counts a user's devices.
	if device, err := st.Device(); err == nil {
		session.SetDevice(device)
	} else {
		log.Warn("the device's name could not be kept: one is made for this run", "err", err)
	}
	s := &Service{}
	eng := engine.New(engine.Config{
		Registry: registry, Logger: log, Memory: st, GeoDir: filepath.Join(st.Dir(), "geo"),
		Web: func() func(address string, http3 bool) http.RoundTripper {
			if b := s.web.Load(); b != nil {
				return b.For
			}
			return nil
		},
		RTC: func() func(ctx context.Context, answer, servers string) (net.Conn, error) {
			if p := s.rtc.Load(); p != nil {
				return p.Bridge.Dial
			}
			return nil
		},
		Network: func() string {
			if name := strings.TrimSpace(host.Network()); name != "" {
				return name
			}
			return platform.NetworkID()
		},
		OpenTUN: func(o engine.TUNOptions) (engine.TUNDevice, error) {
			mtu := o.MTU
			if mtu == 0 {
				mtu = tundev.DefaultMTU
			}
			name := o.Name
			if name == "" {
				name = tundev.DefaultName
			}
			fd, err := host.OpenTun(name, mtu, tunAddress4, tunAddress6, tunResolver)
			if err != nil {
				return nil, err
			}
			return tundev.FromFD(fd, mtu, name)
		},
		// No mark: the app keeps itself out of its own device.
		Resolvers: func() []string {
			var out []string
			for _, text := range strings.Split(host.Resolvers(), ",") {
				// An address that is only good on one link cannot be
				// asked without saying which.
				if addr, err := netip.ParseAddr(strings.TrimSpace(text)); err == nil && !addr.IsLinkLocalUnicast() {
					out = append(out, netip.AddrPortFrom(addr.WithZone(""), 53).String())
				}
			}
			if len(out) == 0 {
				// Where the system does not say, the public ones.
				out = []string{"1.1.1.1:53", "8.8.8.8:53"}
			}
			return out
		},
	})
	// The log is kept at the level the settings ask for.
	if settings, err := st.Settings(); err == nil {
		eng.SetLogLevel(settings.Log.Level)
		eng.ApplyBrowser(settings.Ways)
		eng.ApplyCDN(settings.CDN)
		eng.ApplyWARP(settings.WARP)
	}
	ctx, cancel := context.WithCancel(context.Background())
	agent.Lock()
	name := agent.name
	agent.Unlock()
	s.server = &control.Server{Engine: eng, Store: st, Version: version.String("novra"), Logger: log, Agent: name}
	s.engine, s.cancel = eng, cancel
	events := eng.Subscribe()
	s.done.Add(3)
	go func() {
		defer s.done.Done()
		eng.Run(ctx)
	}()
	go func() {
		defer s.done.Done()
		s.server.KeepSubscriptions(ctx)
	}()
	go func() {
		defer s.done.Done()
		defer events.Cancel()
		for {
			select {
			case update, ok := <-events.C:
				if !ok {
					return
				}
				if raw, err := json.Marshal(update); err == nil {
					host.Event(string(raw))
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return s, nil
}

// callTime is how long a call may take. Connecting returns once the
// attempt is under way, so that the longest call is registering a WARP
// device over a slow network.
const callTime = 3 * time.Minute

// Call runs one method of the control API. The parameters are a JSON
// object, or empty where the method takes none; the result is JSON, "null"
// where the method returns nothing. An error's text is a JSON object with
// the API's code and message, {"code": 1, "message": "..."}.
//
// events.subscribe is not called this way: the events come to Host.Event.
func (s *Service) Call(method, params string) (string, error) {
	if method == control.MethodSubscribe {
		return "", failure(&control.Error{Code: control.CodeNoMethod, Message: "the events of an app come to its host"})
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTime)
	defer cancel()
	result, err := s.server.Call(ctx, method, json.RawMessage(params))
	if err != nil {
		return "", failure(err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return "", failure(err)
	}
	return string(raw), nil
}

// failure returns err as the error Call promises.
func failure(err error) error {
	var api *control.Error
	if !errors.As(err, &api) {
		api = &control.Error{Code: control.CodeInternal, Message: err.Error()}
	}
	raw, _ := json.Marshal(api)
	return errors.New(string(raw))
}

// NetworkChanged tells the engine that the phone's network changed: the
// connection is looked at now instead of when it is next due.
func (s *Service) NetworkChanged() { s.engine.Check() }

// SetSaving tells the engine whether the device saves its battery or data
// (Android's battery saver, Data Saver): it checks no other ways
// meanwhile.
func (s *Service) SetSaving(on bool) { s.engine.SetSaving(on) }

// Close takes the connection down and stops the engine.
func (s *Service) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	s.engine.Disconnect(ctx)
	cancel()
	s.cancel()
	s.done.Wait()
}
