// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"net"

	"github.com/iprodev/novracore/internal/tlsfrag"
)

// sendUrgent sends record b, a ClientHello, on c with an urgent byte in the
// middle of the name it holds, which the far end's system takes out. One alone:
// a second, before the first has arrived, would leave that among the others.
func sendUrgent(c *net.TCPConn, b []byte) error {
	_, at, _ := tlsfrag.NameAt(b[recordHeader:])
	if at == 0 {
		return fmt.Errorf("%w: no name to hide", errNothingSent)
	}
	at += recordHeader
	raw, err := c.SyscallConn()
	if err != nil {
		return errors.Join(errNothingSent, err)
	}
	var letter [1]byte
	rand.Read(letter[:])
	head := append(bytes.Clone(b[:at]), 'a'+letter[0]%26)
	sent := 0
	werr := raw.Write(func(fd uintptr) bool {
		sent, err = writeUrgent(fd, head)
		return !wouldWait(err)
	})
	switch {
	case (werr != nil || err != nil) && sent <= 0:
		return errors.Join(errNothingSent, werr, err)
	case sent != len(head):
		return fmt.Errorf("decoy: %d bytes of %d were sent", sent, len(head))
	}
	_, err = c.Write(b[at:])
	return err
}
