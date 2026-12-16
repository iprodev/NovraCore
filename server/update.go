// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// A server is brought up to date by its installer, run as root. The server
// itself runs as its own user and cannot do that; it asks: it writes what
// it is asked for into a file beside its configuration (UpdateRequestFile),
// which a root service the installer set up watches (systemd's path unit),
// runs the installer for, and answers in UpdateResultFile. The installer
// leaves UpdaterFile there to say the watcher is in place.

const (
	UpdateRequestFile = "update-request"
	UpdateResultFile  = "update-result.json"
	UpdaterFile       = "updater"
)

// UpdateView is how an update stands, as GET /api/update gives it.
type UpdateView struct {
	// Can is whether the server can be brought up to date this way:
	// the installer set the watcher up (NovraServer v0.27.0 and later).
	Can bool `json:"can"`
	// Asked is the version asked for and not yet done ("latest" or
	// vX.Y.Z); empty for none.
	Asked string `json:"asked,omitempty"`
	// Last is how the last one went.
	Last *UpdateResult `json:"last,omitempty"`
}

// UpdateResult is what the watcher wrote of the last update.
type UpdateResult struct {
	At      time.Time `json:"at"`
	OK      bool      `json:"ok"`
	Version string    `json:"version,omitempty"`
	Log     string    `json:"log,omitempty"`
}

var versionName = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// Update says how an update stands.
func (s *Server) Update() UpdateView {
	var v UpdateView
	if _, err := os.Stat(filepath.Join(s.dir, UpdaterFile)); err == nil {
		v.Can = true
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, UpdateRequestFile)); err == nil {
		v.Asked = strings.TrimSpace(string(raw))
		if strings.HasPrefix(v.Asked, "lightwarp:") { // not an update
			v.Asked = ""
		}
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, UpdateResultFile)); err == nil {
		var r UpdateResult
		if json.Unmarshal(raw, &r) == nil {
			v.Last = &r
		}
	}
	return v
}

// AskUpdate asks for the server to be brought to version ("latest" or
// vX.Y.Z, "" for the latest). The server stops and starts again as it is
// done, within a minute or so.
func (s *Server) AskUpdate(version string) error {
	if version == "" {
		version = "latest"
	}
	if version != "latest" && !versionName.MatchString(version) {
		return badRequest("version: latest, or vX.Y.Z")
	}
	if !s.Update().Can {
		return &apiError{409, "this server cannot be brought up to date from here: run its installer once more on it (NovraServer v0.27.0 or later sets that up)", ErrConfig}
	}
	if raw, err := os.ReadFile(filepath.Join(s.dir, UpdateRequestFile)); err == nil && strings.HasPrefix(strings.TrimSpace(string(raw)), "lightwarp:") {
		return &apiError{409, "LightWarp is being installed: try again in a minute", ErrConfig}
	}
	path := filepath.Join(s.dir, UpdateRequestFile)
	if err := os.WriteFile(path+".new", []byte(version+"\n"), 0o640); err != nil {
		return fmt.Errorf("the update could not be asked for: %w", err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		os.Remove(path + ".new")
		return fmt.Errorf("the update could not be asked for: %w", err)
	}
	return nil
}

// SetPanel notes the panel that manages the server's users; "" for none.
func (s *Server) SetPanel(panel string) error {
	panel = strings.TrimSpace(panel)
	if len(panel) > 200 || strings.ContainsAny(panel, "\n\r") {
		return badRequest("panel: a name, on one line")
	}
	_, err := s.change(func(f *File) error {
		f.Panel = panel
		return nil
	})
	return err
}
