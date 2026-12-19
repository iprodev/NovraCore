// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// unit is the engine's systemd unit as the packages have it
// (packaging/linux/novrad.service; a test keeps the two the same).
//
//go:embed novrad.service
var unit string

// Where Install puts the system's engine on Linux, for a computer whose
// Novra is no package (the AppImage): a copy of the program in a directory
// root's alone, so that what root runs is not the file the user may move.
const (
	linuxBin     = "/usr/local/lib/novra/novrad"
	linuxUnit    = "/etc/systemd/system/novrad.service"
	packagedUnit = "/usr/lib/systemd/system/novrad.service"
)

// Install makes a copy of the program at self the system's engine: a
// systemd service started with the system, run as the package runs it, and
// starts it. The group novra is made if there is none, and the user who
// asked (sudo or pkexec) is put in it, so that their app may use the
// engine at once. An engine installed before by Install is replaced, its
// profiles and settings kept. Where Novra's package installed the engine,
// the package keeps it.
func Install(self string) error {
	if os.Geteuid() != 0 {
		return errors.New("install: run as root (sudo)")
	}
	if _, err := os.Stat(packagedUnit); err == nil {
		return errors.New("install: Novra's package installed the engine here, and keeps it up to date")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("install: this system has no systemd; start the engine by hand as root: novrad %s", strings.Join(SystemArgs(), " "))
	}
	if _, err := user.LookupGroup(SystemGroup); err != nil {
		if out, err := exec.Command("groupadd", "--system", SystemGroup).CombinedOutput(); err != nil {
			return fmt.Errorf("install: the group %s: %w: %s", SystemGroup, err, strings.TrimSpace(string(out)))
		}
	}
	if name := asker(); name != "" {
		if out, err := exec.Command("usermod", "-aG", SystemGroup, name).CombinedOutput(); err != nil {
			return fmt.Errorf("install: %s into the group %s: %w: %s", name, SystemGroup, err, strings.TrimSpace(string(out)))
		}
	}
	if err := os.MkdirAll(filepath.Dir(linuxBin), 0o755); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	if err := copyFile(self, linuxBin, 0o755); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	text := strings.Replace(unit, "ExecStart=/usr/bin/novrad ", "ExecStart="+linuxBin+" ", 1)
	if err := os.WriteFile(linuxUnit, []byte(text), 0o644); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", ServiceName}, {"restart", ServiceName}} {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("install: systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Uninstall stops the system's engine Install made and takes it off
// systemd; its profiles and settings stay, and so does the group.
func Uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall: run as root (sudo)")
	}
	if _, err := os.Stat(linuxUnit); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(packagedUnit); err == nil {
			return errors.New("uninstall: Novra's package installed the engine here: remove the package")
		}
		return nil
	}
	exec.Command("systemctl", "disable", "--now", ServiceName).Run()
	for _, path := range []string{linuxUnit, linuxBin} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("uninstall: %w", err)
		}
	}
	exec.Command("systemctl", "daemon-reload").Run()
	return nil
}

// asker is the user who ran Install through sudo or pkexec.
func asker() string {
	if name := os.Getenv("SUDO_USER"); name != "" && name != "root" {
		return name
	}
	if uid := os.Getenv("PKEXEC_UID"); uid != "" && uid != "0" {
		if u, err := user.LookupId(uid); err == nil {
			return u.Username
		}
	}
	return ""
}
