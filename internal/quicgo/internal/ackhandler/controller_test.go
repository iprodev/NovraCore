package ackhandler

import (
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/quicgo/internal/congestion"
	"github.com/iprodev/novracore/internal/quicgo/internal/monotime"
	"github.com/iprodev/novracore/internal/quicgo/internal/protocol"
	"github.com/iprodev/novracore/internal/quicgo/internal/utils"
	"github.com/iprodev/novracore/internal/quicgo/internal/wire"
)

// (This file is Novra's.)

// toldController notes what it is told.
type toldController struct {
	size           int
	sent           []int // what was under way before each packet
	acked, lost    []int // the packets, by the number they were given as they were sent
	under          int   // what it was last said to be under way
	rtt            time.Duration
	ends, nothings int
}

func (c *toldController) Sent(now time.Duration, _, inFlight int) congestion.PacketMark {
	c.sent = append(c.sent, inFlight)
	return congestion.PacketMark{SentAt: now, Delivered: int64(len(c.sent) - 1)}
}
func (c *toldController) NothingToSend(time.Duration) { c.nothings++ }
func (c *toldController) Acked(m congestion.PacketMark, _ int) {
	c.acked = append(c.acked, int(m.Delivered))
}
func (c *toldController) Lost(m congestion.PacketMark, _ int) {
	c.lost = append(c.lost, int(m.Delivered))
}
func (c *toldController) Told(_, rtt time.Duration, inFlight int) {
	c.ends++
	c.rtt, c.under = rtt, inFlight
}
func (c *toldController) Window() int                { return 10 * 1200 }
func (c *toldController) MaySend(time.Duration) bool { return true }
func (c *toldController) NextSend() time.Duration    { return 0 }
func (c *toldController) SetPacketSize(size int)     { c.size = size }

type controlledHandler struct {
	SentPacketHandler
	t    *testing.T
	now  monotime.Time
	made []*toldController
}

func newControlledHandler(t *testing.T) *controlledHandler {
	h := &controlledHandler{t: t, now: monotime.Now()}
	h.SentPacketHandler = NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, true, congestion.AlgorithmNewReno, func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	UseController(h.SentPacketHandler, func() congestion.Controller {
		h.made = append(h.made, &toldController{})
		return h.made[len(h.made)-1]
	}, 1200)
	return h
}

func (h *controlledHandler) told() *toldController { return h.made[len(h.made)-1] }

func (h *controlledHandler) send(n int, enc protocol.EncryptionLevel) (pns []protocol.PacketNumber) {
	h.t.Helper()
	for range n {
		pn := h.PopPacketNumber(enc.PacketNumberSpace())
		h.SentPacket(h.now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, enc, protocol.ECNNon, 1200, false, false)
		pns = append(pns, pn)
	}
	return pns
}

func (h *controlledHandler) ack(enc protocol.EncryptionLevel, pns ...protocol.PacketNumber) {
	h.t.Helper()
	var ranges []wire.AckRange
	for _, pn := range slices.Backward(pns) {
		if n := len(ranges); n > 0 && ranges[n-1].Smallest == pn+1 {
			ranges[n-1].Smallest = pn
			continue
		}
		ranges = append(ranges, wire.AckRange{Smallest: pn, Largest: pn})
	}
	if _, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ranges}, enc, h.now); err != nil {
		h.t.Fatal(err)
	}
}

// A Controller is told of each packet that leaves, is acknowledged or is taken for lost, and
// how many bytes are under way, by quic-go's own count.
func TestWhatAControllerIsTold(t *testing.T) {
	h := newControlledHandler(t)
	c := h.told()
	if c.size != 1200 {
		t.Errorf("a packet is said to be of %d bytes", c.size)
	}
	pns := h.send(6, protocol.Encryption1RTT)
	if !slices.Equal(c.sent, []int{0, 1200, 2400, 3600, 4800, 6000}) {
		t.Errorf("under way before each packet: %v", c.sent)
	}
	h.now = h.now.Add(50 * time.Millisecond)
	h.ack(protocol.Encryption1RTT, pns[:2]...)
	if !slices.Equal(c.acked, []int{0, 1}) || len(c.lost) != 0 || c.under != 4*1200 || c.rtt != 50*time.Millisecond || c.ends != 1 {
		t.Errorf("after two were acknowledged: %+v", c)
	}
	// The third is taken for lost, three after it having come.
	h.ack(protocol.Encryption1RTT, pns[5])
	if !slices.Equal(c.acked, []int{0, 1, 5}) || !slices.Equal(c.lost, []int{2}) || c.under != 2*1200 || c.ends != 2 {
		t.Errorf("after one came before the others: %+v", c)
	}
	// The other two are, once enough time went by.
	h.now = h.GetLossDetectionTimeout()
	if err := h.OnLossDetectionTimeout(h.now); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.lost, []int{2, 3, 4}) || c.under != 0 || c.rtt != 0 || c.ends != 3 {
		t.Errorf("after the timer: %+v", c)
	}
	h.SentPacketHandler.(*sentPacketHandler).NothingToSend(h.now)
	if c.nothings != 1 {
		t.Error("it is not told that there is nothing to send")
	}
	if len(h.made) != 1 {
		t.Errorf("%d were made for one path", len(h.made))
	}
	if h.ECNMode(true) != protocol.ECNUnsupported {
		t.Error("packets are marked for ECN, of which it is not told")
	}
}

// Keys that are dropped take their packets with them, and it is not told of those; but what is
// under way is right the next time.
func TestAControllerAndDroppedKeys(t *testing.T) {
	h := newControlledHandler(t)
	c := h.told()
	h.send(3, protocol.EncryptionInitial)
	h.send(2, protocol.EncryptionHandshake)
	h.DropPackets(protocol.EncryptionInitial, h.now)
	pns := h.send(1, protocol.EncryptionHandshake)
	if got := c.sent[len(c.sent)-1]; got != 2*1200 {
		t.Errorf("%d bytes were under way before the packet after the keys were dropped", got)
	}
	h.now = h.now.Add(20 * time.Millisecond)
	h.ack(protocol.EncryptionHandshake, pns...)
	if len(c.acked) != 1 || len(c.lost) != 0 || c.under != 2*1200 {
		t.Errorf("after one was acknowledged: %+v", c)
	}
}

// Another path is of another Controller, which knows nothing of the one before.
func TestAControllerForEachPath(t *testing.T) {
	h := newControlledHandler(t)
	h.DropPackets(protocol.EncryptionInitial, h.now)
	h.DropPackets(protocol.EncryptionHandshake, h.now)
	h.send(4, protocol.Encryption1RTT)
	h.MigratedPath(h.now, 1300, true)
	if len(h.made) != 2 || h.told().size != 1300 {
		t.Fatalf("%d were made for two paths, the last for packets of %d bytes", len(h.made), h.told().size)
	}
	h.send(1, protocol.Encryption1RTT)
	if first, c := h.made[0], h.told(); len(first.sent) != 4 || !slices.Equal(c.sent, []int{0}) {
		t.Errorf("the first was told of %v, the second of %v", first.sent, c.sent)
	}
	if h.ECNMode(true) != protocol.ECNUnsupported {
		t.Error("packets are marked for ECN on the other path")
	}
}
