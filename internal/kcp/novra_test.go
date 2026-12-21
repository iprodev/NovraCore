// SPDX-License-Identifier: AGPL-3.0-or-later

package kcp

import (
	"bytes"
	"encoding/binary"
	"flag"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	// The kcp-go this is a copy of, for TestTheCopyIsKCPGo573.
	_ "github.com/xtaci/kcp-go/v5"
)

// The tests of kcp-go that take minutes under the race detector, where
// CI runs them, are left out unless NOVRA_KCP_SLOW is set (NOVRA.md).
const slowTests = "^(Test6GBEcho|Test1GBEcho|TestWriteRateLimitEndToEndThroughput)$"

func TestMain(m *testing.M) {
	flag.Parse()
	if os.Getenv("NOVRA_KCP_SLOW") == "" {
		skip := flag.Lookup("test.skip")
		if skip.Value.String() == "" {
			skip.Value.Set(slowTests)
		}
	}
	os.Exit(m.Run())
}

// novraPatch is what Novra put in kcp-go v5.7.3, file by file: each piece
// was put in whole, and with it taken out again the copy is v5.7.3 byte
// for byte (TestTheCopyIsKCPGo573). NOVRA.md says why.
var novraPatch = map[string][]string{
	"kcp.go": {
		`
	// Novra: waiting, if set, reports whether a copy of segment sn still
	// waits in the link's queue: it is not sent again, nor its timer
	// grown, until it has gone (Left).
	waiting func(sn uint32) bool
`,
		`			} else if kcp.waiting != nil && (_itimediff(current, segment.resendts) >= 0 ||
				segment.fastack > 0 && segment.fastack != 0xFFFFFFFF) && kcp.waiting(segment.sn) { // Novra: due, but its copy has not gone yet
				if _itimediff(current, segment.resendts) >= 0 {
					segment.resendts = current + segment.rto
				}
`,
		`// Left is told, by the link, that a copy of segment sn it held has gone,
// dated ts: the segment counts as sent then. Its timer to send it again
// starts now, at the timeout it had, and acks of segments that went before
// it, which came while it waited, do not count as its loss (Novra).
func (kcp *KCP) Left(sn, ts uint32) {
	for i := 0; i < kcp.snd_buf.Len(); i++ {
		if seg := kcp.snd_buf.At(i); seg.sn == sn && seg.acked == 0 {
			if _itimediff(ts, seg.ts) > 0 {
				seg.ts = ts
			}
			seg.resendts = currentMs() + seg.rto
			seg.fastack = 0
			return
		}
	}
}

`,
	},
	"sess.go": {
		`// SetWaiting tells the session how to know that a copy of a segment still
// waits in the link's queue (KCP.waiting); nil, as by default, for a link
// with none (Novra).
func (s *UDPSession) SetWaiting(waiting func(sn uint32) bool) {
	s.mu.Lock()
	s.kcp.waiting = waiting
	s.mu.Unlock()
}

// Left tells the session that a copy of segment sn the link held has gone,
// dated ts (KCP.Left) (Novra).
func (s *UDPSession) Left(sn, ts uint32) {
	s.mu.Lock()
	s.kcp.Left(sn, ts)
	s.mu.Unlock()
}

`,
	},
}

// The copy is kcp-go v5.7.3 and what novraPatch says, nothing else.
func TestTheCopyIsKCPGo573(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command to find kcp-go v5.7.3 with")
	}
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Version}} {{.Dir}}", "github.com/xtaci/kcp-go/v5").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	version, dir, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if version != "v5.7.3" || dir == "" {
		t.Fatalf("the kcp-go the module asks for is %q at %q, not v5.7.3", version, dir)
	}
	theirs, _ := filepath.Glob(filepath.Join(dir, "*.go"))
	ours, _ := filepath.Glob("*.go")
	var names, mine []string
	for _, f := range theirs {
		names = append(names, filepath.Base(f))
	}
	for _, f := range ours {
		if !strings.HasPrefix(f, "novra") {
			mine = append(mine, f)
		}
	}
	sort.Strings(names)
	sort.Strings(mine)
	if strings.Join(names, " ") != strings.Join(mine, " ") {
		t.Fatalf("the copy's files are %v; v5.7.3's are %v", mine, names)
	}
	for _, name := range append(names, "LICENSE") {
		want, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, piece := range novraPatch[name] {
			if n := bytes.Count(got, []byte(piece)); n != 1 {
				t.Fatalf("%s holds this piece of Novra's %d times, not once:\n%s", name, n, piece)
			}
			got = bytes.Replace(got, []byte(piece), nil, 1)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s, without Novra's pieces, is not v5.7.3's: a change not in novraPatch", name)
		}
	}
}

// kcpPair is a sender and a receiver over a line that loses some of what
// is sent and delivers the rest a few steps later, the same way each time
// for the same seed.
type kcpPair struct {
	a, b       *KCP
	toB, toA   [][]byte // sent this step
	line       []flight
	lose       *rand.Rand
	sent, gone [][]byte // all a and b wrote, in order
}

type flight struct {
	p    []byte
	toB  bool
	step int
}

func newKCPPair(seed int64, waiting func(sn uint32) bool) *kcpPair {
	k := &kcpPair{lose: rand.New(rand.NewSource(seed))}
	k.a = NewKCP(7, func(buf []byte, size int) { k.toB = append(k.toB, append([]byte(nil), buf[:size]...)) })
	k.b = NewKCP(7, func(buf []byte, size int) { k.toA = append(k.toA, append([]byte(nil), buf[:size]...)) })
	for _, c := range []*KCP{k.a, k.b} {
		c.NoDelay(0, 10, 0, 1) // as the session sets it (configureKCP)
		c.WndSize(64, 64)
		c.SetMtu(200)
	}
	k.a.stream, k.b.stream = 1, 1
	k.a.waiting = waiting
	return k
}

// step delivers what is due, has a send if it is to, updates both ends,
// and reads what b received; it returns what each end wrote.
func (k *kcpPair) step(n int, data []byte) (toB, toA [][]byte) {
	var left []flight
	for _, f := range k.line {
		switch {
		case f.step > n:
			left = append(left, f)
		case f.toB:
			k.b.Input(f.p, IKCP_PACKET_REGULAR, false)
		default:
			k.a.Input(f.p, IKCP_PACKET_REGULAR, false)
		}
	}
	k.line = left
	if data != nil {
		k.a.Send(data)
	}
	k.toB, k.toA = nil, nil
	k.a.Update()
	k.b.Update()
	buf := make([]byte, 1<<16)
	for k.b.Recv(buf) > 0 {
	}
	for _, p := range k.toB {
		if k.lose.Float64() >= 0.25 {
			k.line = append(k.line, flight{p, true, n + 3})
		}
	}
	for _, p := range k.toA {
		if k.lose.Float64() >= 0.25 {
			k.line = append(k.line, flight{p, false, n + 3})
		}
	}
	return k.toB, k.toA
}

// Without a queue (waiting is nil, on ways not over DNS), or with an empty
// one (waiting is never true), KCP sends what v5.7.3 sends, byte for byte
// and at the same times: the two are run side by side on the same clock.
func TestWithoutAQueueNothingChanges(t *testing.T) {
	for attempt := 1; ; attempt++ {
		ticked, asked, resent := withoutAQueue(t)
		if !ticked {
			if asked == 0 || resent == 0 {
				t.Fatalf("waiting was asked %d times and %d segments were sent again: the test tried nothing", asked, resent)
			}
			return
		}
		if attempt == 5 {
			t.Fatal("the clock moved within a step five times over; the two could not be run side by side")
		}
	}
}

// withoutAQueue runs it once; ticked is that the clock moved within a step,
// after which the two may differ for that alone.
func withoutAQueue(t *testing.T) (ticked bool, asked, resent int) {
	none := newKCPPair(1, nil)
	empty := newKCPPair(1, func(uint32) bool { asked++; return false })
	pace := rand.New(rand.NewSource(2))
	seen := map[uint32]bool{}
	data := bytes.Repeat([]byte("novra"), 900)
	for n := 0; n < 300; n++ {
		var send []byte
		if n%40 == 0 {
			send = data
		}
		for now := currentMs(); currentMs() == now; {
		}
		now := currentMs()
		aNone, bNone := none.step(n, send)
		aEmpty, bEmpty := empty.step(n, send)
		if currentMs() != now {
			return true, 0, 0
		}
		if !same(aNone, aEmpty) || !same(bNone, bEmpty) {
			t.Fatalf("step %d: with an empty queue KCP wrote\n%x\n%x\nand without one\n%x\n%x", n, aEmpty, bEmpty, aNone, bNone)
		}
		for _, p := range aNone {
			for ; len(p) >= IKCP_OVERHEAD; p = p[IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(p[20:24])):] {
				if p[4] == IKCP_CMD_PUSH {
					sn := binary.LittleEndian.Uint32(p[12:16])
					if seen[sn] {
						resent++
					}
					seen[sn] = true
				}
			}
		}
		time.Sleep(time.Duration(2+pace.Intn(24)) * time.Millisecond)
	}
	return false, asked, resent
}

func same(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// A segment whose copy waits in the link's queue is not sent again, by its
// timer or by acks of later segments, nor its timer grown; when its copy
// goes (Left), it counts as sent then: its timer starts then, at the
// timeout it had, and acks of segments that went before it do not count as
// its loss.
func TestAWaitingSegmentIsNotSentAgain(t *testing.T) {
	queued := map[uint32]bool{}
	k := newKCPPair(3, func(sn uint32) bool { return queued[sn] })
	k.lose = rand.New(rand.NewSource(3))
	k.a.Send(bytes.Repeat([]byte{1}, 3*176)) // three whole segments
	k.a.Update()
	if len(k.toB) != 3 {
		t.Fatalf("KCP wrote %d packets of three segments", len(k.toB))
	}
	first := k.a.snd_buf.At(0)
	rto := first.rto
	queued[0] = true
	// The two later ones arrive, and their acks.
	k.b.Input(k.toB[1], IKCP_PACKET_REGULAR, false)
	k.b.Input(k.toB[2], IKCP_PACKET_REGULAR, false)
	k.toA = nil
	k.b.Update()
	acks := k.toA
	for _, p := range acks {
		k.a.Input(p, IKCP_PACKET_REGULAR, false)
	}
	if first.fastack == 0 {
		t.Fatal("the acks of the later segments did not count against the first")
	}
	until := time.Now().Add(time.Duration(3*rto) * time.Millisecond)
	for time.Now().Before(until) {
		k.toB = nil
		k.a.Update()
		if len(k.toB) > 0 {
			t.Fatalf("a segment waiting in the queue was sent again: %x", k.toB)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if first.xmit != 1 || first.rto != rto {
		t.Fatalf("waiting, it was sent %d times and its timeout grew from %d to %d", first.xmit, rto, first.rto)
	}

	delete(queued, 0)
	k.a.Left(0, currentMs())
	gone := time.Now()
	// Acks of segments that went before it no longer count as its loss.
	for _, p := range acks {
		k.a.Input(p, IKCP_PACKET_REGULAR, false)
	}
	if first.fastack != 0 {
		t.Fatalf("after it went, acks of segments that went before it counted %d against it", first.fastack)
	}
	for {
		k.toB = nil
		k.a.Update()
		if len(k.toB) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	after := time.Since(gone)
	if after < time.Duration(rto-15)*time.Millisecond || after > time.Duration(rto+100)*time.Millisecond {
		t.Errorf("sent again %v after its copy went; its timeout is %dms", after, rto)
	}
	if first.xmit != 2 {
		t.Errorf("it was sent %d times", first.xmit)
	}
}
