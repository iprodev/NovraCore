// SPDX-License-Identifier: AGPL-3.0-or-later

package sysproxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
)

// kind is one of a network service's proxies, by the words networksetup
// names it with.
type kind string

const (
	web    kind = "webproxy"
	secure kind = "securewebproxy"
	socks  kind = "socksfirewallproxy"
)

var kinds = []kind{web, secure, socks}

// proxy is one proxy of a network service, as it was.
type proxy struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server,omitempty"`
	Port    string `json:"port,omitempty"`
}

// service is what a network service's proxy settings were.
type service struct {
	Proxies map[kind]proxy `json:"proxies"`
	Bypass  []string       `json:"bypass"`
}

func set(addrs Addrs, state string, log *slog.Logger) (func(), error) {
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("sysproxy: setting the system's proxy needs root")
	}
	services, err := networkServices()
	if err != nil {
		return nil, fmt.Errorf("sysproxy: the network services: %w", err)
	}
	before := map[string]service{}
	for _, svc := range services {
		s := service{Proxies: map[kind]proxy{}, Bypass: bypassOf(svc)}
		for _, k := range kinds {
			s.Proxies[k] = proxyOf(svc, k)
		}
		before[svc] = s
	}
	if state != "" {
		if b, err := json.Marshal(before); err == nil {
			os.WriteFile(state, b, 0o600)
		}
	}
	httpHost, httpPort, hasHTTP := reachable(addrs.HTTP)
	socksHost, socksPort, hasSOCKS := reachable(addrs.SOCKS)
	for _, svc := range services {
		if hasHTTP {
			setsome(log, svc, "-setwebproxy", svc, httpHost, httpPort)
			setsome(log, svc, "-setsecurewebproxy", svc, httpHost, httpPort)
		}
		if hasSOCKS {
			setsome(log, svc, "-setsocksfirewallproxy", svc, socksHost, socksPort)
		}
		setsome(log, svc, append([]string{"-setproxybypassdomains", svc}, bypass...)...)
	}
	log.Info("the system's proxy points at the engine", "http", addrs.HTTP, "socks5", addrs.SOCKS)
	return func() {
		put(before, log)
		if state != "" {
			os.Remove(state)
		}
	}, nil
}

func recoverFrom(b []byte, log *slog.Logger) {
	var before map[string]service
	if json.Unmarshal(b, &before) == nil {
		put(before, log)
	}
}

// put sets each service's proxies back as they were.
func put(before map[string]service, log *slog.Logger) {
	for svc, s := range before {
		for _, k := range kinds {
			p := s.Proxies[k]
			if p.Enabled && p.Server != "" {
				setsome(log, svc, "-set"+string(k), svc, p.Server, p.Port)
			} else {
				setsome(log, svc, "-set"+string(k)+"state", svc, "off")
			}
		}
		args := append([]string{"-setproxybypassdomains", svc}, s.Bypass...)
		if len(s.Bypass) == 0 {
			args = append(args, "Empty")
		}
		setsome(log, svc, args...)
	}
	log.Info("the system's proxy settings are as they were")
}

func setsome(log *slog.Logger, svc string, args ...string) {
	if out, err := exec.Command("networksetup", args...).CombinedOutput(); err != nil {
		log.Warn("a network service's proxy could not be set", "service", svc, "setting", args[0], "err", err, "said", strings.TrimSpace(string(out)))
	}
}

func networkServices() ([]string, error) {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}
	var services []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for first := true; sc.Scan(); first = false {
		line := strings.TrimSpace(sc.Text())
		if first && strings.Contains(line, "asterisk") || line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

func proxyOf(svc string, k kind) proxy {
	out, err := exec.Command("networksetup", "-get"+string(k), svc).Output()
	if err != nil {
		return proxy{}
	}
	return parseProxy(out)
}

// parseProxy reads what networksetup says of a proxy:
// "Enabled: Yes", "Server: 127.0.0.1", "Port: 8080".
func parseProxy(out []byte) proxy {
	var p proxy
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "Enabled":
			p.Enabled = value == "Yes"
		case "Server":
			p.Server = value
		case "Port":
			p.Port = value
		}
	}
	return p
}

func bypassOf(svc string) []string {
	out, err := exec.Command("networksetup", "-getproxybypassdomains", svc).Output()
	if err != nil {
		return nil
	}
	return parseBypass(out)
}

// parseBypass reads the list, which is a sentence when it is empty.
func parseBypass(out []byte) []string {
	var list []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, " ") {
			continue
		}
		list = append(list, line)
	}
	return list
}
