package congestion

import (
	"time"

	"github.com/iprodev/novracore/internal/quicgo/internal/monotime"
	"github.com/iprodev/novracore/internal/quicgo/internal/protocol"
)

// A Controller is a congestion control from outside of quic-go. (This file is
// Novra's.)
//
// All that happens to a connection's packets is told to it from the connection's
// own goroutine, one thing after another. Times are those of a clock that only
// goes on, from a beginning of no meaning; never 0. How many bytes are under way
// is told each time: a Controller is not to count them itself, as packets stop
// being under way without being acknowledged or lost, too, and it isn't told so
// (keys that are dropped, a retry, a packet sent again by a probe).
type Controller interface {
	// Sent is told of a packet that leaves now and is to be acknowledged,
	// inFlight being the bytes under way before it. What it returns is kept
	// with the packet.
	Sent(now time.Duration, size, inFlight int) PacketMark
	// NothingToSend is told whenever a packet might leave and there is none.
	NothingToSend(now time.Duration)
	// Acked and Lost are told of each packet that was acknowledged, or is taken
	// for lost; a lost probe for the path's MTU is not told of.
	Acked(mark PacketMark, size int)
	Lost(mark PacketMark, size int)
	// Told ends what one ACK frame, or one timer, had to tell with Acked and
	// Lost. rtt is the round trip the frame measured, the far end's delay and
	// all, 0 if none; inFlight, the bytes under way after it.
	Told(now, rtt time.Duration, inFlight int)
	// Window is how many bytes may be under way.
	Window() int
	// MaySend reports whether the pace lets a packet leave now, and NextSend
	// when it lets the next; 0, at once.
	MaySend(now time.Duration) bool
	NextSend() time.Duration
	// SetPacketSize is told how large the path takes packets.
	SetPacketSize(size int)
}

// PacketMark is what a Controller keeps with a packet.
type PacketMark struct {
	// SentAt is when the packet left, and InFlight what was under way with it.
	SentAt   time.Duration
	InFlight int
	// Delivered is how many bytes had been acknowledged then, DeliveredAt when
	// the last of them were, and FirstSentAt when the newest packet of those
	// had been sent.
	Delivered                int64
	DeliveredAt, FirstSentAt time.Duration
}

// controlled is a Controller as the rest of quic-go has a congestion control.
type controlled struct{ Controller }

var _ SendAlgorithm = controlled{}

// NewControlled returns c as a SendAlgorithm. What SendAlgorithm has no words for
// is told to c itself.
func NewControlled(c Controller, maxDatagramSize protocol.ByteCount) SendAlgorithm {
	c.SetPacketSize(int(maxDatagramSize))
	return controlled{c}
}

func (c controlled) TimeUntilSend() monotime.Time { return monotime.Time(c.NextSend()) }

func (c controlled) HasPacingBudget(now monotime.Time) bool { return c.MaySend(time.Duration(now)) }

func (c controlled) CanSend(bytesInFlight protocol.ByteCount) bool {
	return int(bytesInFlight) < c.Window()
}

func (c controlled) GetCongestionWindow() protocol.ByteCount { return protocol.ByteCount(c.Window()) }

func (c controlled) SetMaxDatagramSize(s protocol.ByteCount) { c.SetPacketSize(int(s)) }

func (controlled) OnPacketSent(monotime.Time, protocol.PacketNumber, protocol.ByteCount, bool) {}
func (controlled) MaybeExitSlowStart()                                                         {}
func (controlled) OnPacketAcked(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount, monotime.Time) {
}
func (controlled) OnCongestionEvent(protocol.PacketNumber)                          {}
func (controlled) OnECNCongestionEvent(protocol.PacketNumber, int64, monotime.Time) {}
func (controlled) OnSpuriousLoss(protocol.PacketNumber)                             {}
