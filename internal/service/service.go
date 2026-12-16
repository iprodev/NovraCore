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
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/control"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/platform"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/store"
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
// has its control socket (packaging/linux/novrad.service): what the
// command line turns to when its user has no engine of their own. Empty
// where there is no such place yet.
var SystemSocket = map[string]string{"linux": "/run/novra/novrad.sock"}[runtime.GOOS]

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
	ln, err := control.Listen(socket)
	if err != nil {
		return err
	}
	if o.Group != "" {
		// Anyone may connect; Admit decides who gets an answer.
		if err := os.Chmod(socket, 0o666); err != nil {
			ln.Close()
			return fmt.Errorf("control: %w", err)
		}
		if info, err := os.Stat(filepath.Dir(socket)); err == nil && info.Mode().Perm()&0o001 == 0 {
			o.Logger.Warn("the members of the group cannot reach the control socket: its directory is closed to them", "group", o.Group, "dir", filepath.Dir(socket))
		}
	}

	if device, err := st.Device(); err == nil {
		session.SetDevice(device)
	} else {
		o.Logger.Warn("the device's name could not be kept: one is made for this run", "err", err)
	}
	eng := engine.New(engine.Config{
		Registry: o.Registry, Logger: o.Logger, Memory: st, Network: platform.NetworkID,
		OpenTUN: OpenTUN, Mark: tundev.DefaultMark, GeoDir: filepath.Join(st.Dir(), "geo"),
	})
	eng.SetLogLevel(settings.Log.Level)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		eng.Run(ctx)
	}()
	cs := &control.Server{Engine: eng, Store: st, Version: o.Version, Logger: o.Logger, Admit: admit,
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

// admitter returns what decides who may use the control socket of an
// engine that serves the members of group: root and the engine's own user
// may do everything, the members of the group everything but name files,
// and anyone else nothing, with the command that would let them in.
func admitter(group string) (func(net.Conn) (control.Access, error), error) {
	g, err := user.LookupGroup(group)
	if err != nil {
		return nil, fmt.Errorf("the group whose members may use the engine: %w", err)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("the group %s: its number is %q", group, g.Gid)
	}
	own := uint32(os.Getuid())
	return func(conn net.Conn) (control.Access, error) {
		p, err := control.PeerOf(conn)
		if err != nil {
			return 0, err
		}
		switch {
		case p.UID == 0 || p.UID == own:
			return control.AccessAll, nil
		case p.InGroup(uint32(gid)):
			return control.AccessUser, nil
		}
		name := strconv.FormatUint(uint64(p.UID), 10)
		if u, err := user.LookupId(name); err == nil {
			name = u.Username
		}
		return 0, fmt.Errorf("this engine serves root and the members of the group %s, and %s is not one; to let them in: sudo usermod -aG %s %s", group, name, group, name)
	}, nil
}

// OpenTUN opens the system's tunnel device for an engine.
func OpenTUN(o engine.TUNOptions) (engine.TUNDevice, error) {
	dev, err := tundev.Open(tundev.Config{Name: o.Name, MTU: o.MTU, Mark: o.Mark, Logger: o.Logger})
	if err != nil {
		return nil, err
	}
	return dev, nil
}
