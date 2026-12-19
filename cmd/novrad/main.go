// SPDX-License-Identifier: AGPL-3.0-or-later

// Command novrad is the engine as a service. It connects profiles and
// keeps them connected, and is told what to do through the control API,
// by novra or by a user interface.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/iprodev/novracore/cli"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/service"
	"github.com/iprodev/novracore/internal/version"
)

const usage = `usage:
  novrad [-dir DIR] [-socket PATH] [-socket-group GROUP] [-v]
                                    run the engine until it is stopped. It
                                    keeps profiles, settings and what it has
                                    learnt in DIR (novra in your settings
                                    directory unless said otherwise), and
                                    answers novra on a socket there: novra
                                    profile, novra up, novra status. If the
                                    settings name a profile to connect at
                                    the start, it is connected, and tried
                                    until it is. DIR may also be named in
                                    NOVRA_DIR. With -socket-group, the
                                    members of GROUP may use the socket too,
                                    as when novrad is the system's service
                                    and the app is theirs. novra service
                                    does the same.
  novrad install                    make this program the system's engine,
                                    started with the system, and start it
                                    (macOS, Windows, and Linux with
                                    systemd where Novra's package is not
                                    installed; root or an administrator).
                                    The Novra app then uses it for
                                    everyone on the computer; on Linux for
                                    the group novra, which the user who
                                    ran it through sudo is put in.
  novrad uninstall                  stop the system's engine and take it
                                    off; its profiles and settings stay
  novrad version
`

func main() {
	hostdns.Install()
	if service.UnderServiceManager() {
		// Started by Windows as the system's engine.
		if err := service.RunUnderServiceManager(cli.Args(), version.String("novrad")); err != nil {
			fmt.Fprintln(os.Stderr, "novrad:", err)
			os.Exit(1)
		}
		return
	}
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
		case "install":
			self, err := os.Executable()
			if err != nil {
				return err
			}
			if self, err = filepath.EvalSymlinks(self); err != nil {
				return err
			}
			if err := service.Install(self); err != nil {
				return err
			}
			_, err = fmt.Fprintln(stdout, "the system's engine is installed and running; its socket:", service.SystemSocket)
			return err
		case "uninstall":
			if err := service.Uninstall(); err != nil {
				return err
			}
			_, err := fmt.Fprintln(stdout, "the system's engine is stopped and taken off; its profiles and settings stay in", service.SystemDir)
			return err
		}
	}
	return service.Command(ctx, args, stderr, version.String("novrad"))
}
