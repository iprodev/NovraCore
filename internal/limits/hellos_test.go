// SPDX-License-Identifier: AGPL-3.0-or-later

package limits

import (
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"
)

// Short connections begin with the smaller hello where few packets get through, until two in
// a row of any of the network's ways had no answer to it: then with the usual one for a day,
// the next run's too.
func TestWhereTheHelloIsSmaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := NewHellos(time.Time{}, nil)
		one, other := New(Learned{}, nil, nil).WithHellos(h), New(Learned{}, nil, nil).WithHellos(h)
		// Each begins after the one before was known to have no answer.
		began := func() time.Time { time.Sleep(time.Second); return time.Now() }
		if !one.SmallHello(40) || !one.SmallHello(59) || one.SmallHello(60) || one.SmallHello(0) || New(Learned{}, nil, nil).SmallHello(40) || (*Limits)(nil).SmallHello(40) {
			t.Fatal("it is smaller elsewhere, or not there")
		}
		one.SmallHelloDid(began(), false)
		other.SmallHelloDid(began(), true)
		one.SmallHelloDid(began(), false)
		if !one.SmallHello(40) {
			t.Error("two had no answer, but not in a row, and it is the usual one")
		}
		other.SmallHelloDid(began(), false)
		if one.SmallHello(40) || other.SmallHello(40) {
			t.Error("two in a row had no answer, and it is the smaller one still")
		}
		other.SmallHelloDid(began(), true) // one that was on its way
		if other.SmallHello(40) {
			t.Error("one more was answered, and it is the smaller one again")
		}
		raw, _ := json.Marshal(other.Learned())
		var back Learned
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		if next := New(back, nil, nil).WithHellos(NewHellos(back.Usual, nil)); next.SmallHello(40) || back.Stale(time.Now().Add(23*time.Hour)) {
			t.Errorf("the next run does not know: %s", raw)
		}
		time.Sleep(hellosFor)
		if !one.SmallHello(40) || !other.SmallHello(40) {
			t.Error("a day later it is the usual one still")
		}
		// Nine that were under way together while the line stood still are one.
		together := began()
		time.Sleep(4 * time.Second)
		for i := range 9 {
			one.SmallHelloDid(together.Add(time.Duration(i)*time.Millisecond), false)
		}
		if !one.SmallHello(40) {
			t.Error("those that were under way together are counted each")
		}
		if one.SmallHelloDid(began(), false); one.SmallHello(40) {
			t.Error("one that began after that had no answer either, and it is the smaller one still")
		}
	})
}
