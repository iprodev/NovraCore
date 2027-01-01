// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"log/slog"
	"strconv"
	"sync"
	"time"
)

// Some networks lose many of the large packets that a device sends over UDP, at whatever rate they go,
// and hardly any of its small ones: on a line in Iran 45 in a hundred of those of 1292 bytes, for hours,
// while the round trip did not grow. By what there is to see it is so by flow, some losing all of them:
// so a connection whose first packet is a large one may never be answered, and one that goes on over
// another port find that one silent. From which size on it is so, and why, is not known. So packets have
// PacketMost bytes at the most to begin with; and where many of those are lost all the same, and not
// because the line is full, smaller ones are tried beside them (Sizer). What fared better is kept for the
// network and the way (Sizes).
const (
	// PacketMost is how many bytes a packet of QUIC's has at the most, without what scrambling adds:
	// what its first ones are to have at the least. PacketLeast is the least it may come to.
	PacketMost  = 1200
	packetLess  = 1000
	PacketLeast = 800

	// Of so many large packets that arrived or were lost it is told how many are, and of twice as many
	// where two sizes are compared. From more than sizeLost of them on smaller ones are tried, which are
	// kept where no more than half as many of those are lost.
	sizeTells = 32
	sizeLost  = 0.2
	// Where none fared better they are tried again after sizeRests; where nothing was told, after
	// sizeAgain, and twice as long each time; what did fare better stands for learnedFor.
	sizeRests = time.Hour
	sizeAgain = 2 * time.Second
	// The line is full where the round trip is slowTimes as long as it was at the shortest, and slowBy
	// longer at the least.
	slowTimes = 1.5
	slowBy    = 50 * time.Millisecond
)

// smaller is the size that is tried where packets of size are lost; 0, none.
func smaller(size int) int {
	switch {
	case size > packetLess:
		return packetLess
	case size > PacketLeast:
		return PacketLeast
	}
	return 0
}

// Sizes is how large the packets of a way over QUIC are on one network, as far as it was learned there.
// All the connections of the way have it together. A nil Sizes has learned nothing, and learns nothing.
type Sizes struct {
	log  *slog.Logger
	keep func()

	mu    sync.Mutex
	kept  Sized
	told  bool      // whether the far end takes small first packets (Sized.Takes) is known
	rests time.Time // none is tried before
	void  int       // how often nothing was told, one after another
	said  bool      // that they are smaller, by this run
}

// Sized is what Sizes learned, to be kept between runs: packets have no more than Size bytes, larger ones
// having been lost, since At; and Takes, that the far end takes first packets of QUIC's as small.
type Sized struct {
	Size  int       `json:"size,omitempty"`
	At    time.Time `json:"at,omitzero"`
	Takes bool      `json:"takes,omitempty"`
}

// Last is when it was learned, and Stale reports whether that is too long ago to say anything of now.
func (s Sized) Last() time.Time          { return s.At }
func (s Sized) Stale(now time.Time) bool { return s.Size == 0 || now.Sub(s.At) >= learnedFor }

// NewSizes returns a Sizes that has learned what was kept, if that is not stale. keep, if not nil, is
// called each time something was learned.
func NewSizes(kept Sized, log *slog.Logger, keep func()) *Sizes {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Sizes{log: log, keep: keep}
	if !kept.Stale(time.Now()) && kept.Size >= PacketLeast && kept.Size < PacketMost {
		s.kept, s.told = kept, true
	}
	return s
}

// Learned returns what s has learned.
func (s *Sizes) Learned() Sized {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.kept
}

// Size is how many bytes the packets have at the most.
func (s *Sizes) Size() int {
	if s == nil {
		return PacketMost
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sizeLocked()
}

func (s *Sizes) sizeLocked() int {
	if s.kept.Stale(time.Now()) {
		return PacketMost
	}
	if !s.said {
		s.said = true
		s.log.Info("large packets were lost on this network: this way's are smaller, as was found", "bytes", s.kept.Size, "since", s.kept.At.UTC().Format(time.DateTime))
	}
	return s.kept.Size
}

// First is how many bytes the first packets of a connection have, before it is made: as many as the
// others, where the far end takes them. beside is that it is begun beside another that is not answered,
// which may be for how large its own are: so it is the other way about.
func (s *Sizes) First(beside bool) int {
	if s == nil {
		return PacketMost
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	size := s.sizeLocked()
	switch {
	case s.told && !s.kept.Takes, beside == (size < PacketMost):
		return PacketMost
	case beside:
		return PacketLeast
	}
	return size
}

// Takes notes whether the far end takes first packets of less than PacketMost bytes.
func (s *Sizes) Takes(takes bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.told = true; s.kept.Takes != takes {
		s.kept.Takes = takes
		s.keepLocked()
	}
}

func (s *Sizes) keepLocked() {
	if s.keep != nil && s.kept.Size != 0 {
		go s.keep()
	}
}

// try is what is to be tried where packets of size are lost, lost being how many of them; 0, nothing yet.
func (s *Sizes) try(size int, lost share, rtt time.Duration) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	less := smaller(size)
	if less == 0 || time.Now().Before(s.rests) {
		return 0
	}
	s.log.Debug("many of the large packets that this device sends are lost, and not for a full line: smaller ones are tried beside them", "bytes", size, "lost", lost.String(), "smaller", less, "round trip", rtt.Round(time.Millisecond))
	return less
}

// found has packets have no more than size bytes from now on, of which so many were lost, and so many of
// those of was bytes.
func (s *Sizes) found(size int, lost share, was int, wasLost share) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kept.Size, s.kept.At, s.said, s.void = size, time.Now(), true, 0
	s.log.Info("smaller packets get through on this network where larger ones are lost: this way's are smaller for a day", "bytes", size, "lost", lost.String(), "larger", was, "larger lost", wasLost.String())
	s.keepLocked()
}

// none is that nothing smaller than size fared better.
func (s *Sizes) none(size int, lost share) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rests, s.void = time.Now().Add(sizeRests), 0
	s.log.Info("many of the large packets that this device sends are lost on this network, and as many of smaller ones: they stay as large", "bytes", size, "lost", lost.String())
}

// nothing is that what was tried told nothing.
func (s *Sizes) nothing() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rests = time.Now().Add(min(sizeAgain<<s.void, sizeRests))
	s.void = min(s.void+1, 16)
}

// share is how many of some packets were lost.
type share struct{ all, lost int }

func (s share) of() float64 { return float64(s.lost) / float64(max(s.all, 1)) }

func (s share) String() string { return strconv.FormatFloat(100*s.of(), 'f', 1, 64) + "%" }

// Sizer finds out for one connection whether smaller packets fare better than large ones. It is told of
// all that go, from one goroutine, and says after each how large the next may be. Where many of the large
// ones were lost, and the line was not full, every other one is smaller: so it is seen of both on the
// same flows and at the same time. Where no more than half as many of the smaller ones were lost all are
// for a while, and where that holds then too they stay so: of packets of two sizes on a line that lets
// just so many bytes through, the smaller ones find room more often, and alone they do not.
type Sizer struct {
	of  *Sizes
	set func(bytes int)

	size int // of the large packets
	less int // what is tried; 0, nothing
	// alone: all are of less now, was of those of size having been lost when they were not; none, where
	// the connection began so.
	alone        bool
	was          share
	large, small share
	soonest      time.Duration
	trips        time.Duration // together, of so many round trips since it was last judged
	tripped      int
	all          share // of the large ones, for as long as the connection lasted
}

// For returns what finds it out for one connection, whose packets are to have size bytes once it is
// made, and whose first ones have first (First); set has the next be of no more than so many. Where the
// first ones are smaller, as another's were not answered, all are to begin with, and then both are tried:
// where nothing large gets through nothing would be heard of what is lost. It is nil where nothing is to
// be learned.
func (s *Sizes) For(size, first int, set func(bytes int)) *Sizer {
	if s == nil {
		return nil
	}
	z := &Sizer{of: s, set: set, size: size}
	if first < size {
		z.less, z.alone = first, true
	}
	return z
}

// Made is told that the connection is made.
func (z *Sizer) Made() {
	if z.less > 0 {
		z.set(z.less)
		return
	}
	z.set(z.size)
}

// isLarge reports whether a packet has as many bytes as those have that are filled up to size.
func isLarge(bytes, size int) bool { return size > 0 && bytes > size*9/10 && bytes <= size }

// Sent is told of a packet that goes, and is to be acknowledged.
func (z *Sizer) Sent(bytes int) {
	switch {
	case z.less == 0 || z.alone:
	case isLarge(bytes, z.size):
		z.set(z.less)
	case isLarge(bytes, z.less):
		z.set(z.size)
	}
}

// Fared is told of one that arrived, or was lost.
func (z *Sizer) Fared(bytes int, lost bool) {
	of := &z.large
	switch {
	case isLarge(bytes, z.size):
	case isLarge(bytes, z.less):
		of = &z.small
	default:
		return
	}
	for _, s := range []*share{of, &z.all} {
		if s.all++; lost {
			s.lost++
		}
	}
}

// Told is told that this was all for now, and of a round trip, if one was measured.
func (z *Sizer) Told(rtt time.Duration) {
	if rtt > 0 {
		if z.soonest == 0 || rtt < z.soonest {
			z.soonest = rtt
		}
		z.trips += rtt
		z.tripped++
	}
	switch {
	case z.alone:
		if z.small.all < sizeTells {
			return
		}
		switch {
		case z.was.all == 0:
			z.alone = false
		case z.small.of() <= z.was.of()/2:
			z.of.found(z.less, z.small, z.size, z.was)
			z.size, z.less, z.alone, z.was = z.less, 0, false, share{}
		case z.slow():
			z.leave()
		default:
			z.next(z.was)
		}
	case z.less > 0:
		if z.large.all < 2*sizeTells || z.small.all < 2*sizeTells {
			return
		}
		switch {
		case z.large.of() <= sizeLost || z.slow():
			z.leave() // it is over, or the line is full now
		case z.small.of() <= z.large.of()/2:
			z.alone, z.was = true, z.large
			z.set(z.less)
		default:
			z.next(z.large)
		}
	default:
		if z.large.all < sizeTells {
			return
		}
		if z.large.of() > sizeLost && !z.slow() {
			z.less = z.of.try(z.size, z.large, z.trips/time.Duration(max(z.tripped, 1)))
		}
		if size := z.of.Size(); z.less == 0 && size < z.size {
			z.size = size // another connection of the way's found it
			z.set(size)
		}
	}
	z.large, z.small, z.trips, z.tripped = share{}, share{}, 0, 0
}

// next tries what is smaller still, or, where there is nothing, leaves the packets as large as they were;
// lost is how many of those were lost.
func (z *Sizer) next(lost share) {
	if less := smaller(z.less); less > 0 {
		z.less, z.alone = less, false
		z.set(z.size)
		return
	}
	z.of.none(z.size, lost)
	z.stay()
}

// leave has it be for now: nothing was told.
func (z *Sizer) leave() {
	z.of.nothing()
	z.stay()
}

// stay has all be as large as they were.
func (z *Sizer) stay() {
	z.less, z.alone = 0, false
	z.set(z.size)
}

// slow reports whether the line is full: answers take longer than they did at the shortest.
func (z *Sizer) slow() bool {
	trip := z.trips / time.Duration(max(z.tripped, 1))
	return trip > max(time.Duration(slowTimes*float64(z.soonest)), z.soonest+slowBy)
}

// Said is what a log says of it at the connection's end: how large its packets were, and how many of the
// large ones were lost.
func (z *Sizer) Said() []any {
	if z == nil {
		return nil
	}
	return []any{"packet size", z.size, "large packets lost", z.all.String()}
}
