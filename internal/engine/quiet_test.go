// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"log/slog"

	"github.com/iprodev/novracore/internal/carrier"
)

// quietLog is a log that keeps nothing.
func quietLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// No test asks the real resolvers inside the country: one that asks says whom (Config.inside).
func init() { insideList = func() []carrier.Endpoint { return nil } }
