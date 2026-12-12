// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"sync"

	"github.com/iprodev/novracore/internal/noise"
)

// A user's public key is worked out from their private key once, not at
// every change of the file: the file is checked whole at each change, and
// with ten thousand users that took a second.
var publics struct {
	sync.Mutex
	of map[string][noise.KeySize]byte
}

// publicsMost is how many keys are kept before they are all forgotten.
const publicsMost = 1 << 18

// publicOf is the public key of the private key key, as the file has it.
func publicKeyOf(key string) ([noise.KeySize]byte, error) {
	publics.Lock()
	pub, ok := publics.of[key]
	publics.Unlock()
	if ok {
		return pub, nil
	}
	k, err := noise.ParseKey(key)
	if err != nil {
		return pub, err
	}
	p, err := noise.PublicKey(k)
	if err != nil {
		return pub, err
	}
	pub = [noise.KeySize]byte(p)
	publics.Lock()
	if publics.of == nil || len(publics.of) >= publicsMost {
		publics.of = map[string][noise.KeySize]byte{}
	}
	publics.of[key] = pub
	publics.Unlock()
	return pub, nil
}
