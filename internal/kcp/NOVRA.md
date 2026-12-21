# kcp-go, as Novra uses it

This folder is [kcp-go](https://github.com/xtaci/kcp-go) **v5.7.3**
(`github.com/xtaci/kcp-go/v5`, MIT, see LICENSE), its `.go` files and
its tests as they are, with one small change of Novra's. Every other file
here whose name begins with `novra` is Novra's.

It is a copy, not a `replace` in go.mod, because a `replace` holds only in
this module: NovraServer and the app, which build NovraCore as a
dependency, would get kcp-go unchanged.

## What was changed, and why

Over DNS a packet can be sent only in a query, or in the answer to one, so
what KCP writes waits in the way's queue (internal/dnswire/queue.go) until
there is one: at the server, often for seconds. Unchanged, KCP counts a
segment as sent when it puts it in the queue. Its timer to send it again
then runs while the segment waits: it sends it again while the first copy
still waits, which helps nothing and fills the queue, and the timeout grows
each time, so that after a silence the server's segments are sent again
only after long timeouts. The round trip KCP measures also takes in the
wait, so the server's timeout is much longer than the app's.

With the change, a link whose queue tells of departures
(`transport.Departures`, which the DNS way's client and server are) tells
KCP:

- `waiting(sn)`: whether a copy of segment `sn` still waits in the queue.
  While it does, the segment is not sent again, by its timer or by acks of
  later segments, and its timeout does not grow.
- `Left(sn, ts)`: that a copy of it has just gone, dated `ts`. It counts
  as sent then: its timer starts then, at the timeout it had, and acks of
  segments that went before it (which a packet kept for a roomier answer
  lets come first), or that came while it waited, do not count as its
  loss.

And the session (internal/session/noisekcp.go, `kcpLeft`) moves the date of
each segment of data forward by the time it waited, as it goes, so that the
round trip is measured from when it went (acks keep the other end's dates).

Without a queue (ways not over DNS: `waiting` is not set), or with one
empty (`waiting` is never true), KCP is v5.7.3 to the byte: the change
only adds a branch taken when `waiting` is set and a segment is due to be
sent again, and two methods.

The whole change, against v5.7.3:

```diff
--- a/kcp.go
+++ b/kcp.go
@@ -245,6 +245,11 @@
 	output output_callback // callback to write data to the underlying transport
 
 	log logoutput_callback // trace log callback
+
+	// Novra: waiting, if set, reports whether a copy of segment sn still
+	// waits in the link's queue: it is not sent again, nor its timer
+	// grown, until it has gone (Left).
+	waiting func(sn uint32) bool
 }
 
 type ackItem struct {
@@ -903,6 +908,11 @@
 				needsend = true
 				segment.rto = kcp.rx_rto
 				segment.resendts = current + segment.rto
+			} else if kcp.waiting != nil && (_itimediff(current, segment.resendts) >= 0 ||
+				segment.fastack > 0 && segment.fastack != 0xFFFFFFFF) && kcp.waiting(segment.sn) { // Novra: due, but its copy has not gone yet
+				if _itimediff(current, segment.resendts) >= 0 {
+					segment.resendts = current + segment.rto
+				}
 			} else if segment.fastack >= resent && segment.fastack != 0xFFFFFFFF { // fast retransmit
 				needsend = true
 				segment.fastack = 0xFFFFFFFF // must wait until RTO to reset
@@ -1168,6 +1178,23 @@
 	return 0
 }
 
+// Left is told, by the link, that a copy of segment sn it held has gone,
+// dated ts: the segment counts as sent then. Its timer to send it again
+// starts now, at the timeout it had, and acks of segments that went before
+// it, which came while it waited, do not count as its loss (Novra).
+func (kcp *KCP) Left(sn, ts uint32) {
+	for i := 0; i < kcp.snd_buf.Len(); i++ {
+		if seg := kcp.snd_buf.At(i); seg.sn == sn && seg.acked == 0 {
+			if _itimediff(ts, seg.ts) > 0 {
+				seg.ts = ts
+			}
+			seg.resendts = currentMs() + seg.rto
+			seg.fastack = 0
+			return
+		}
+	}
+}
+
 // WaitSnd returns the number of segments in the send buffer and send queue.
 func (kcp *KCP) WaitSnd() int {
 	return kcp.snd_buf.Len() + kcp.snd_queue.Len()
--- a/sess.go
+++ b/sess.go
@@ -961,6 +961,23 @@
 // GetConv returns the session's conversation ID.
 func (s *UDPSession) GetConv() uint32 { return s.kcp.conv }
 
+// SetWaiting tells the session how to know that a copy of a segment still
+// waits in the link's queue (KCP.waiting); nil, as by default, for a link
+// with none (Novra).
+func (s *UDPSession) SetWaiting(waiting func(sn uint32) bool) {
+	s.mu.Lock()
+	s.kcp.waiting = waiting
+	s.mu.Unlock()
+}
+
+// Left tells the session that a copy of segment sn the link held has gone,
+// dated ts (KCP.Left) (Novra).
+func (s *UDPSession) Left(sn, ts uint32) {
+	s.mu.Lock()
+	s.kcp.Left(sn, ts)
+	s.mu.Unlock()
+}
+
 // GetRTO returns the session's current RTO.
 func (s *UDPSession) GetRTO() uint32 {
 	s.mu.Lock()
```

## Tests

- `TestTheCopyIsKCPGo573` takes the pieces above (`novraPatch` in
  novra_test.go) out of the copy and finds kcp-go v5.7.3 byte for byte, its
  LICENSE too. A change here not written there fails it.
- `TestWithoutAQueueNothingChanges` runs KCP without a queue and with an
  empty one side by side, on the same clock, over the same lossy line, and
  finds the same packets at the same times.
- `TestAWaitingSegmentIsNotSentAgain`: what the change is for.
- kcp-go's own tests run as they are, but three that take minutes under the
  race detector, where CI runs them (`Test6GBEcho`, `Test1GBEcho`,
  `TestWriteRateLimitEndToEndThroughput`); `NOVRA_KCP_SLOW=1` runs them
  too.

## Moving to a newer kcp-go

Copy its `.go` files and LICENSE over these, put the pieces above back in,
change the version here, in go.mod (kcp-go is still required there, by the
tests alone) and in `TestTheCopyIsKCPGo573`, and update `novraPatch`.
