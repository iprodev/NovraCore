// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !darwin && !windows

package sysproxy

import "log/slog"

func set(Addrs, string, *slog.Logger) (func(), error) { return nil, ErrUnsupported }

func recoverFrom([]byte, *slog.Logger) {}
