// SPDX-License-Identifier: AGPL-3.0-or-later

// Command novrad is the engine as a service. It connects profiles and
// keeps them connected, and is told what to do through the control API,
// by novra or by a user interface.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/iprodev/novracore/cli"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/service"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/version"
)

const usage = `usage:
  novrad [-dir DIR] [-socket PATH] [-v]
                                    run the engine until it is stopped. It
                                    keeps profiles, settings and what it has
                                    learnt in DIR (novra in your settings
                                    directory unless said otherwise), and
                                    answers novra on a socket there: novra
                                    profile, novra up, novra status. If the
                                    settings name a profile to connect at
                                    the start, it is connected, and tried
                                    until it is.
  novrad version
`

func main() {
	hostdns.Install()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, cli.Args(), os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit status.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	err := serve(ctx, args, stdout, stderr)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, cli.ErrUsage):
		cli.Report(stderr, "novrad", usage, args, err)
		return 2
	default:
		fmt.Fprintln(stderr, "novrad:", err)
		return 1
	}
}

func serve(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "version":
			_, err := fmt.Fprintln(stdout, version.String("novrad"))
			return err
		case "help", "-h", "--help":
			_, err := fmt.Fprint(stdout, usage)
			return err
		}
	}
	fs := flag.NewFlagSet("novrad", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "")
	socket := fs.String("socket", "", "")
	verbose := fs.Bool("v", false, "")
	if err := cli.Parse(fs, args, 0, 0, ""); err != nil {
		return err
	}
	if *dir == "" {
		var err error
		if *dir, err = store.DefaultDir(); err != nil {
			return err
		}
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	return service.Run(ctx, service.Options{
		Dir: *dir, Socket: *socket,
		Registry: builtin.Registry(),
		Version:  version.String("novrad"),
		Logger:   slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level})),
	})
}
