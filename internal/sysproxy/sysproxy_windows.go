// SPDX-License-Identifier: AGPL-3.0-or-later

package sysproxy

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// settingsKey is where a user's Internet settings are, under the user's
// own branch of the registry.
const settingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// user is what one user's proxy settings were; a value that was not
// there is nil.
type user struct {
	Enable   *uint32 `json:"enable"`
	Server   *string `json:"server"`
	Override *string `json:"override"`
}

func set(addrs Addrs, state string, log *slog.Logger) (func(), error) {
	server := ""
	if host, port, ok := reachable(addrs.HTTP); ok {
		server = host + ":" + port
	} else if host, port, ok := reachable(addrs.SOCKS); ok {
		server = "socks=" + host + ":" + port
	}
	override := strings.Join(windowsBypass(), ";")
	users := signedIn()
	if len(users) == 0 {
		return nil, errors.New("sysproxy: no signed-in user's settings were found")
	}
	before := map[string]user{}
	for _, sid := range users {
		k, err := registry.OpenKey(registry.USERS, sid+`\`+settingsKey, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			log.Warn("a user's proxy settings could not be opened", "user", sid, "err", err)
			continue
		}
		var u user
		if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
			e := uint32(v)
			u.Enable = &e
		}
		if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
			u.Server = &v
		}
		if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
			u.Override = &v
		}
		before[sid] = u
		k.Close()
	}
	if len(before) == 0 {
		return nil, errors.New("sysproxy: no user's proxy settings could be changed")
	}
	if state != "" {
		if b, err := json.Marshal(before); err == nil {
			os.WriteFile(state, b, 0o600)
		}
	}
	for sid := range before {
		k, err := registry.OpenKey(registry.USERS, sid+`\`+settingsKey, registry.SET_VALUE)
		if err != nil {
			continue
		}
		err = errors.Join(k.SetStringValue("ProxyServer", server), k.SetStringValue("ProxyOverride", override), k.SetDWordValue("ProxyEnable", 1))
		k.Close()
		if err != nil {
			log.Warn("a user's proxy could not be set", "user", sid, "err", err)
		}
	}
	log.Info("the system's proxy points at the engine", "proxy", server)
	return func() {
		put(before, log)
		if state != "" {
			os.Remove(state)
		}
	}, nil
}

func recoverFrom(b []byte, log *slog.Logger) {
	var before map[string]user
	if json.Unmarshal(b, &before) == nil {
		put(before, log)
	}
}

func put(before map[string]user, log *slog.Logger) {
	for sid, u := range before {
		k, err := registry.OpenKey(registry.USERS, sid+`\`+settingsKey, registry.SET_VALUE)
		if err != nil {
			continue
		}
		if u.Enable != nil {
			k.SetDWordValue("ProxyEnable", *u.Enable)
		} else {
			k.SetDWordValue("ProxyEnable", 0)
		}
		for name, v := range map[string]*string{"ProxyServer": u.Server, "ProxyOverride": u.Override} {
			if v != nil {
				k.SetStringValue(name, *v)
			} else {
				k.DeleteValue(name)
			}
		}
		k.Close()
	}
	log.Info("the system's proxy settings are as they were")
}

// signedIn returns the security IDs of the users whose settings are in
// the registry now: those signed in, and the one running this.
func signedIn() []string {
	k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	var sids []string
	for _, n := range names {
		if strings.HasPrefix(n, "S-1-5-21-") && !strings.HasSuffix(n, "_Classes") {
			sids = append(sids, n)
		}
	}
	return sids
}

// windowsBypass is the list in the form the Internet settings take.
func windowsBypass() []string {
	return []string{"localhost", "127.*", "10.*", "172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.2*", "172.30.*", "172.31.*", "192.168.*", "169.254.*", "<local>"}
}
