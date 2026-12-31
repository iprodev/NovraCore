// SPDX-License-Identifier: AGPL-3.0-or-later

package tundev

import (
	"errors"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Windows asks the resolvers of all its networks for a name at once, and
// takes the first answer: that the device's resolver is first in line keeps
// no name from the resolver of the network under the tunnel. A rule of its
// DNS client does, which says whom to ask for the names under a suffix
// (its name resolution policy); ours is for every name. To block port 53
// elsewhere would do as well, but a name that does not exist takes 12 s
// then, as the others are still waited for.
const (
	policies = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	// ourPolicy is the name of our rule among them. It is always the same,
	// so that one left behind by a run that was killed is found.
	ourPolicy = `{4e6f7672-6120-4465-7669-636520444e53}`
)

// askAlone has the system ask server, and no other resolver, for every name.
// The rule is one the registry forgets when the system starts anew.
func askAlone(server netip.Addr) error {
	parent, _, err := registry.CreateKey(registry.LOCAL_MACHINE, policies, registry.CREATE_SUB_KEY)
	if err != nil {
		return err
	}
	defer parent.Close()
	rule, err := createVolatile(parent, ourPolicy)
	if err != nil {
		return err
	}
	err = errors.Join(
		rule.SetDWordValue("Version", 2),
		rule.SetStringsValue("Name", []string{"."}),
		rule.SetStringValue("GenericDNSServers", server.String()),
		rule.SetDWordValue("ConfigOptions", 8), // it is about the servers to ask
	)
	rule.Close()
	if err == nil {
		err = policiesChanged()
	}
	if err != nil {
		askAsBefore()
	}
	return err
}

// askAsBefore takes the rule of askAlone away, and reports whether there was
// one.
func askAsBefore() bool {
	if registry.DeleteKey(registry.LOCAL_MACHINE, policies+`\`+ourPolicy) != nil {
		return false
	}
	policiesChanged()
	return true
}

// policiesChanged has the system's DNS client read its rules anew, and forget
// the names it looked up by those before.
func policiesChanged() error {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(manager)
	client, err := windows.OpenService(manager, windows.StringToUTF16Ptr("Dnscache"), windows.SERVICE_PAUSE_CONTINUE)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(client)
	var status windows.SERVICE_STATUS
	if err := windows.ControlService(client, windows.SERVICE_CONTROL_PARAMCHANGE, &status); err != nil {
		return err
	}
	// As `ipconfig /flushdns` does.
	if flushResolverCache.Find() == nil {
		flushResolverCache.Call()
	}
	return nil
}

var (
	flushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")
	regCreateKeyEx     = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")
)

// createVolatile creates or opens the key name under parent, to write to; one
// it creates lasts until the system starts anew (REG_OPTION_VOLATILE).
func createVolatile(parent registry.Key, name string) (registry.Key, error) {
	text, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	const optionVolatile = 1
	var key windows.Handle
	code, _, _ := regCreateKeyEx.Call(uintptr(parent), uintptr(unsafe.Pointer(text)), 0, 0, optionVolatile, registry.SET_VALUE, 0, uintptr(unsafe.Pointer(&key)), 0)
	if code != 0 {
		return 0, windows.Errno(code)
	}
	return registry.Key(key), nil
}

// recoverState takes away the rule a run that was killed left behind.
func recoverState(cfg Config) {
	if askAsBefore() {
		cfg.Logger.Info("the rule by which names are asked of the tunnel alone, which a run that ended badly left behind, is taken away")
	}
}
