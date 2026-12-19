// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const isDarwin = true

// Where the system's engine lives on macOS: a copy of the program in a
// directory root's alone, so that the app the user may move or replace
// is not what root runs.
const (
	installDir = "/Library/Application Support/Novra"
	plistPath  = "/Library/LaunchDaemons/app.iprodev.novrad.plist"
	logPath    = "/Library/Logs/Novra/novrad.log"
)

// Install makes a copy of the program at self the system's engine,
// started with the system and kept running by launchd, and starts it. An
// engine already installed is replaced, its profiles and settings kept.
// It needs root.
func Install(self string) error {
	if os.Geteuid() != 0 {
		return errors.New("install: run as root (sudo)")
	}
	launchctl("bootout", "system/"+ServiceName)
	for _, dir := range []string{installDir, filepath.Dir(logPath)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("install: %w", err)
		}
		os.Chown(dir, 0, 0)
		os.Chmod(dir, 0o755)
	}
	if err := os.MkdirAll(SystemDir, 0o700); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	bin := filepath.Join(installDir, "novrad")
	if err := copyFile(self, bin, 0o755); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	if err := os.WriteFile(plistPath, plist(bin), 0o644); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	os.Chown(plistPath, 0, 0)
	if out, err := launchctl("bootstrap", "system", plistPath); err != nil {
		return fmt.Errorf("install: launchctl bootstrap: %w: %s", err, out)
	}
	return nil
}

// Uninstall stops the system's engine and takes it off launchd; its
// profiles and settings stay.
func Uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall: run as root (sudo)")
	}
	launchctl("bootout", "system/"+ServiceName)
	for _, path := range []string{plistPath, filepath.Join(installDir, "novrad")} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("uninstall: %w", err)
		}
	}
	return nil
}

func launchctl(args ...string) (string, error) {
	out, err := exec.Command("/bin/launchctl", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// plist is launchd's description of the system's engine.
func plist(bin string) []byte {
	var b bytes.Buffer
	esc := func(s string) string {
		var e bytes.Buffer
		xml.EscapeText(&e, []byte(s))
		return e.String()
	}
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + ServiceName + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range append([]string{bin}, SystemArgs()...) {
		b.WriteString("\t\t<string>" + esc(a) + "</string>\n")
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>` + logPath + `</string>
	<key>StandardErrorPath</key>
	<string>` + logPath + `</string>
</dict>
</plist>
`)
	return b.Bytes()
}

// copyFile copies src to dst by way of a file beside it, so that a
// program running from dst goes on running.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".novrad-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}
