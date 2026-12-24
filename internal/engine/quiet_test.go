// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import "log/slog"

// quietLog is a log that keeps nothing.
func quietLog() *slog.Logger { return slog.New(slog.DiscardHandler) }
