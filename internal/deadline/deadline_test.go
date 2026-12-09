// SPDX-License-Identifier: AGPL-3.0-or-later

package deadline

import (
	"testing"
	"time"
)

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestDeadline(t *testing.T) {
	d := New()
	if closed(d.Done()) {
		t.Fatal("new deadline is already done")
	}

	d.Set(time.Now().Add(-time.Second))
	if !closed(d.Done()) {
		t.Fatal("deadline in the past is not done")
	}

	d.Set(time.Time{})
	if closed(d.Done()) {
		t.Fatal("disarmed deadline is still done")
	}

	// A waiter on the current channel sees a deadline set after it began
	// waiting.
	ch := d.Done()
	d.Set(time.Now().Add(20 * time.Millisecond))
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("deadline set while waiting never fired")
	}

	// Re-arming after it fired works.
	d.Set(time.Now().Add(time.Hour))
	if closed(d.Done()) {
		t.Fatal("re-armed deadline is done")
	}
	d.Set(time.Time{})
}
