// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/iprodev/novracore/internal/tundev"
)

// dataAccess is who may open the directory the system's engine keeps its
// files in: SYSTEM and the administrators alone. The control socket in it
// has its own (admit_windows.go).
const dataAccess = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// LogPath is where the system's engine writes its log on Windows.
var LogPath = filepath.Join(filepath.Dir(SystemSocket), "novrad.log")

// Install makes the program at self the system's engine: a service that
// starts with the system and is started again when it stops, started now.
// The program stays where it is (where the installer put it, beside
// wintun.dll). An engine already installed is pointed at self, its
// profiles and settings kept. It needs an administrator.
func Install(self string) error {
	if err := prepareDirs(); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("install: the service manager (run as an administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err == nil {
		stopService(s)
		cfg, err := s.Config()
		if err == nil {
			cfg.BinaryPathName = windows.EscapeArg(self) + " " + joinArgs(SystemArgs())
			cfg.StartType = mgr.StartAutomatic
			err = s.UpdateConfig(cfg)
		}
		if err != nil {
			s.Close()
			return fmt.Errorf("install: %w", err)
		}
	} else {
		s, err = m.CreateService(ServiceName, self, mgr.Config{
			DisplayName: "Novra engine",
			Description: "Connects Novra's profiles and keeps them connected, for the Novra app.",
			StartType:   mgr.StartAutomatic,
		}, SystemArgs()...)
		if err != nil {
			return fmt.Errorf("install: %w", err)
		}
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 3600)
	if err := s.Start(); err != nil {
		return fmt.Errorf("install: the service did not start: %w", err)
	}
	return nil
}

// Uninstall stops the system's engine and takes it off the system's
// services; its profiles and settings stay.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("uninstall: the service manager (run as an administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return nil // not installed
	}
	defer s.Close()
	stopService(s)
	tundev.Recover("", nil)
	if err := s.Delete(); err != nil {
		return fmt.Errorf("uninstall: %w", err)
	}
	return nil
}

func stopService(s *mgr.Service) {
	status, err := s.Control(svc.Stop)
	if err != nil {
		return
	}
	for deadline := time.Now().Add(20 * time.Second); status.State != svc.Stopped && time.Now().Before(deadline); {
		time.Sleep(300 * time.Millisecond)
		if status, err = s.Query(); err != nil {
			return
		}
	}
}

func joinArgs(args []string) string {
	out := ""
	for i, a := range args {
		if i > 0 {
			out += " "
		}
		out += windows.EscapeArg(a)
	}
	return out
}

// prepareDirs makes the directory of the system's engine and closes it to
// everyone but SYSTEM and the administrators.
func prepareDirs() error {
	dir := filepath.Dir(SystemSocket)
	if err := os.MkdirAll(SystemDir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(dataAccess)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// UnderServiceManager reports whether the program was started by the
// service manager, as the system's engine.
func UnderServiceManager() bool {
	yes, err := svc.IsWindowsService()
	return err == nil && yes
}

// RunUnderServiceManager runs the service with args (Command) as the
// service manager asks, until it is told to stop. Its log goes to
// LogPath, begun afresh once it grows past a few megabytes.
func RunUnderServiceManager(args []string, version string) error {
	return svc.Run(ServiceName, &handler{args: args, version: version})
}

type handler struct {
	args    []string
	version string
}

func (h *handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	log := openLog()
	defer log.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Command(ctx, h.args, log, h.version) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, context.Canceled) {
				fmt.Fprintln(log, "novrad:", err)
				return true, 1
			}
			return false, 0
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(15 * time.Second):
				}
				return false, 0
			}
		}
	}
}

type logFile struct{ *os.File }

func openLog() io.WriteCloser {
	if info, err := os.Stat(LogPath); err == nil && info.Size() > 4<<20 {
		os.Rename(LogPath, LogPath+".old")
	}
	f, err := os.OpenFile(LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nopCloser{io.Discard}
	}
	return logFile{f}
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }
