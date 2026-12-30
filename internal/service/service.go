// SPDX-License-Identifier: AGPL-3.0-or-later

// Package service is the engine as a service: an engine, the store it
// keeps its profiles in, and the control API in front of both, run until
// they are told to stop. It is what novrad is, apart from its command
// line.
package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/control"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/platform"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/sysproxy"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/tundev"
	"github.com/iprodev/novracore/internal/version"
)

// SocketName is the control socket's file name in the store's directory.
const SocketName = "novrad.sock"

// Options are what a service is run with.
type Options struct {
	// Dir is the store's directory.
	Dir string
	// Socket is the control socket's path, SocketName in Dir if empty.
	Socket string
	// Group, if set, opens the control socket to the members of this
	// group as well as to root and the service's own user: for an engine
	// that runs as a service of the system and is driven by its users'
	// programs. They may do everything but name files for the engine to
	// read (control.AccessUser).
	Group string
	// Registry holds the stages chains are built from.
	Registry *transport.Registry
	// Version is the program's, for the API.
	Version string
	Logger  *slog.Logger
	// Ready, if set, is called once the socket answers.
	Ready func(socket string)
}

// SocketIn returns the path of the control socket of the service whose
// store is in dir.
func SocketIn(dir string) string { return filepath.Join(dir, SocketName) }

// SystemSocket is where the engine that runs as a service of the system
// has its control socket (packaging/linux/novrad.service, Install on
// macOS and Windows): what the command line and the app turn to when
// their user has no engine of their own. Empty where there is no such
// place.
var SystemSocket = map[string]string{
	"linux":   "/run/novra/novrad.sock",
	"darwin":  "/var/run/novra/novrad.sock",
	"windows": `C:\ProgramData\Novra\novrad.sock`,
}[runtime.GOOS]

// SystemDir is where the engine that runs as a service of the system
// keeps its profiles and settings: root's, SYSTEM's and the
// administrators' alone.
var SystemDir = map[string]string{
	"linux":   "/var/lib/novra",
	"darwin":  "/Library/Application Support/Novra/data",
	"windows": `C:\ProgramData\Novra\data`,
}[runtime.GOOS]

// Run runs the service until ctx is done, then takes the connection down
// and returns. It fails at once if the store cannot be opened, its
// settings cannot be read, or another service answers on the socket.
func Run(ctx context.Context, o Options) error {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	st, err := store.Open(o.Dir)
	if err != nil {
		return err
	}
	settings, err := st.Settings()
	if err != nil {
		return err
	}
	socket := o.Socket
	if socket == "" {
		socket = SocketIn(o.Dir)
	}
	var admit func(net.Conn) (control.Access, error)
	if o.Group != "" {
		if admit, err = admitter(o.Group); err != nil {
			return err
		}
	}
	if o.Group != "" {
		// The socket's directory, where the system has not made it.
		if err := os.MkdirAll(filepath.Dir(socket), 0o755); err != nil {
			return fmt.Errorf("control: %w", err)
		}
	}
	ln, err := control.Listen(socket)
	if err != nil {
		return err
	}
	if o.Group != "" {
		// Anyone may connect; Admit decides who gets an answer.
		if err := openSocket(socket); err != nil {
			ln.Close()
			return fmt.Errorf("control: %w", err)
		}
		if info, err := os.Stat(filepath.Dir(socket)); err == nil && runtime.GOOS != "windows" && info.Mode().Perm()&0o001 == 0 {
			o.Logger.Warn("the members of the group cannot reach the control socket: its directory is closed to them", "group", o.Group, "dir", filepath.Dir(socket))
		}
	}
	// What a run that ended badly left changed in the system's settings
	// is put back before anything else.
	tundev.Recover(st.Dir(), o.Logger)
	sysproxy.Recover(st.Dir(), o.Logger)

	if device, err := st.Device(); err == nil {
		session.SetDevice(device)
	} else {
		o.Logger.Warn("the device's name could not be kept: one is made for this run", "err", err)
	}
	eng := engine.New(engine.Config{
		Registry: o.Registry, Logger: o.Logger, Memory: st, Network: platform.NetworkID,
		OpenTUN: OpenTUNIn(st.Dir()), Mark: tundev.DefaultMark, GeoDir: filepath.Join(st.Dir(), "geo"),
		SystemProxy: SystemProxyIn(st.Dir(), o.Logger),
	})
	eng.SetLogLevel(settings.Log.Level)
	eng.ApplyCDN(settings.CDN)
	eng.ApplyWARP(settings.WARP)
	eng.ApplyWays(settings.Ways)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		eng.Run(ctx)
	}()
	// What the control API has to tell goes to the engine's log, which is the one that an app
	// shows and its user sends to whoever helps, and from there to the service's own.
	cs := &control.Server{Engine: eng, Store: st, Version: o.Version, Logger: eng.Logger(), Admit: admit,
		Agent: "Novra/" + strings.TrimPrefix(version.Version, "v") + " (" + runtime.GOOS + ")"}
	go func() {
		defer wg.Done()
		cs.KeepSubscriptions(ctx)
	}()
	var served error
	go func() {
		defer wg.Done()
		defer cancel()
		served = cs.Serve(ctx, ln)
	}()
	if o.Group != "" {
		o.Logger.Info("the engine is running", "dir", o.Dir, "socket", socket, "group", o.Group)
	} else {
		o.Logger.Info("the engine is running", "dir", o.Dir, "socket", socket)
	}
	if o.Ready != nil {
		o.Ready(socket)
	}

	// The profile to connect at the start is kept trying: a service
	// often starts before the network does.
	if id := settings.ConnectOnStart; id != "" {
		profile, err := st.Profile(id)
		var others map[string]config.Profile
		if err == nil {
			others, err = engine.Others(settings.Routing, profile.ID, st.Profile)
		}
		if err == nil {
			err = eng.Connect(ctx, profile, settings, engine.ConnectOptions{KeepTrying: true, Others: others})
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			o.Logger.Error("the profile to connect at the start was not connected", "profile", id, "err", err)
		}
	}

	wg.Wait()
	if served != nil {
		return fmt.Errorf("the control socket: %w", served)
	}
	return nil
}

// OpenTUN opens the system's tunnel device for an engine.
func OpenTUN(o engine.TUNOptions) (engine.TUNDevice, error) { return OpenTUNIn("")(o) }

// OpenTUNIn returns what opens the system's tunnel device for an engine
// whose store is in dir: what the device changes in the system's settings
// is written down there while it is up (tundev.Config.StateDir).
func OpenTUNIn(dir string) func(engine.TUNOptions) (engine.TUNDevice, error) {
	return func(o engine.TUNOptions) (engine.TUNDevice, error) {
		dev, err := tundev.Open(tundev.Config{Name: o.Name, MTU: o.MTU, Mark: o.Mark, StateDir: dir, Logger: o.Logger})
		if err != nil {
			return nil, err
		}
		return dev, nil
	}
}

// SystemProxyIn returns what points the system's proxy settings at an
// engine's proxies (engine.Config.SystemProxy), whose store is in dir;
// nil where the system's settings cannot be set (sysproxy).
func SystemProxyIn(dir string, log *slog.Logger) func(engine.ProxyAddrs) (func(), error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		return nil
	}
	return func(a engine.ProxyAddrs) (func(), error) {
		return sysproxy.Set(sysproxy.Addrs{HTTP: a.HTTP, SOCKS: a.SOCKS}, dir, log)
	}
}
