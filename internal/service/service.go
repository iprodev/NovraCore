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
	"path/filepath"
	"sync"

	"github.com/iprodev/novracore/internal/control"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/platform"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/tundev"
)

// SocketName is the control socket's file name in the store's directory.
const SocketName = "novrad.sock"

// Options are what a service is run with.
type Options struct {
	// Dir is the store's directory.
	Dir string
	// Socket is the control socket's path, SocketName in Dir if empty.
	Socket string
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
	ln, err := control.Listen(socket)
	if err != nil {
		return err
	}

	eng := engine.New(engine.Config{
		Registry: o.Registry, Logger: o.Logger, Memory: st, Network: platform.NetworkID,
		OpenTUN: OpenTUN, Mark: tundev.DefaultMark,
	})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		eng.Run(ctx)
	}()
	var served error
	go func() {
		defer wg.Done()
		defer cancel()
		served = (&control.Server{Engine: eng, Store: st, Version: o.Version, Logger: o.Logger}).Serve(ctx, ln)
	}()
	o.Logger.Info("the engine is running", "dir", o.Dir, "socket", socket)
	if o.Ready != nil {
		o.Ready(socket)
	}

	// The profile to connect at the start is kept trying: a service
	// often starts before the network does.
	if id := settings.ConnectOnStart; id != "" {
		profile, err := st.Profile(id)
		if err == nil {
			err = eng.Connect(ctx, profile, settings, engine.ConnectOptions{KeepTrying: true})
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
func OpenTUN(o engine.TUNOptions) (engine.TUNDevice, error) {
	dev, err := tundev.Open(tundev.Config{Name: o.Name, MTU: o.MTU, Mark: o.Mark, Logger: o.Logger})
	if err != nil {
		return nil, err
	}
	return dev, nil
}
