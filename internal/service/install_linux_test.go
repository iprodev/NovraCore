// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"os"
	"strings"
	"testing"
)

// The unit Install writes is the packages' own, with the program where
// Install puts it.
func TestTheUnitIsThePackagesOwn(t *testing.T) {
	packaged, err := os.ReadFile("../../packaging/linux/novrad.service")
	if err != nil {
		t.Fatal(err)
	}
	if string(packaged) != unit {
		t.Fatal("internal/service/novrad.service is not packaging/linux/novrad.service: copy the one changed over the other")
	}
	if !strings.Contains(unit, "ExecStart=/usr/bin/novrad -dir "+SystemDir+" -socket "+SystemSocket+" -socket-group "+SystemGroup+"\n") {
		t.Fatal("the unit does not run the engine as SystemArgs say")
	}
}
