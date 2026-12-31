// SPDX-License-Identifier: AGPL-3.0-or-later

// Command zzlink writes a link anew with its DNS carriers at the tests' rate.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/iprodev/novracore/internal/config"
)

func main() {
	p, err := config.DecodeLink(os.Args[1])
	if err != nil {
		panic(err)
	}
	for i, c := range p.Chains {
		o := map[string]any{}
		if err := json.Unmarshal(c.Carrier.Options, &o); err != nil {
			panic(err)
		}
		o["rate_limit"] = 500
		raw, _ := json.Marshal(o)
		p.Chains[i].Carrier.Options = raw
	}
	l, err := config.EncodeLink(p)
	if err != nil {
		panic(err)
	}
	fmt.Println(l)
}
