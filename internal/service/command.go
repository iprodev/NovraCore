// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"flag"
	"io"
	"log/slog"

	"github.com/iprodev/novracore/cli"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/redact"
	"github.com/iprodev/novracore/internal/store"
)

// Command runs the service from a command line, [-dir DIR] [-socket PATH]
// [-socket-group GROUP] [-v], until ctx is done: what novrad does, and novra service, so that
// one program can be both where there is room for one, as on a router.
// Its log goes to log, and version is what it says it is.
func Command(ctx context.Context, args []string, log io.Writer, version string) error {
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "")
	socket := fs.String("socket", "", "")
	group := fs.String("socket-group", "", "")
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
	return Run(ctx, Options{
		Dir: *dir, Socket: *socket, Group: *group,
		Registry: builtin.Registry(),
		Version:  version,
		Logger:   slog.New(redact.NewHandler(slog.NewTextHandler(log, &slog.HandlerOptions{Level: level}))),
	})
}
