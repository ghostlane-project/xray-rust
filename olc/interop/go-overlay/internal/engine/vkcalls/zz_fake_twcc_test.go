//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): how faithfully a
// leg's transport-wide feedback reports what the fake SFU sent it. An SFU's
// sender-side estimator sizes a consumer's forward rate from the arrival
// deltas in that feedback; a receiver that stamps arrivals coarsely or late
// shows it delay that the path never had. The fake keeps, by transport-wide
// number, when it wrote each packet to the leg's socket, and compares each
// pair of consecutive packets a feedback reports received: the receiver's
// arrival delta against the fake's send delta.

package vkcalls

import (
	"sync"
	"time"

	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/srtp/v3"
)

const (
	// fakeVKTWCCBucket is how much wall clock one bucket of the record
	// covers: the gate sums the buckets inside each cell.
	fakeVKTWCCBucket = 2 * time.Second
	// fakeVKTWCCStepUS is the arrival-delta histogram's step: the 250 µs
	// the feedback's deltas are counted in (RFC draft holmer-rmcat).
	fakeVKTWCCStepUS = 250
	// fakeVKTWCCSteps is how many steps the histogram has before its last
	// bin, which holds everything from 20 ms up.
	fakeVKTWCCSteps = 80
	// fakeVKFbStep and fakeVKFbSteps are the feedback-interval histogram:
	// 10 ms steps to 500 ms, then everything longer.
	fakeVKFbStep  = 10 * time.Millisecond
	fakeVKFbSteps = 50
	// fakeVKTWCCFar is a send delta beyond which the two numbers are not
	// neighbours (a number reused after the 16 bits wrapped).
	fakeVKTWCCFar = int64(time.Second / time.Microsecond)
)

// FakeVKTWCC is one bucket of a leg's feedback record.
type FakeVKTWCC struct {
	// Unix is the bucket's start, in seconds.
	Unix int64 `json:"unix"`
	// Feedback is the transport-wide feedback packets the leg sent in the
	// bucket; FbGaps the intervals between one and the one before it,
	// FbGapSumUS their sum and FbGap their histogram (fakeVKFbStep).
	Feedback   int   `json:"feedback"`
	FbGaps     int   `json:"fb_gaps"`
	FbGapSumUS int64 `json:"fb_gap_sum_us"`
	FbGap      []int `json:"fb_gap"`
	// Received and Missing are the packets the feedback said arrived and
	// did not.
	Received int `json:"received"`
	Missing  int `json:"missing"`
	// Unnamed is the numbers between the end of one feedback and the base
	// of the next: numbers no feedback said anything of (a receiver that
	// starts each feedback at its first unreported arrival leaves a loss
	// that falls between two feedbacks out; Chrome and pion name it).
	Unnamed int `json:"unnamed"`
	// Pairs is the consecutive received packets compared: AbsSumUS adds
	// |arrival delta - send delta|, SignedSumUS adds arrival delta - send
	// delta (above zero: the receiver saw the gaps grow), Zero counts the
	// arrival deltas of zero, and Abs is the histogram of the first
	// (fakeVKTWCCStepUS).
	Pairs       int   `json:"pairs"`
	AbsSumUS    int64 `json:"abs_sum_us"`
	SignedSumUS int64 `json:"signed_sum_us"`
	Zero        int   `json:"zero"`
	Abs         []int `json:"abs"`
	// Probes is the padding-only probes sent in the bucket (fakeVKProbe);
	// ProbeAcked and ProbeMissing what the feedback said of probes, as it
	// came in the bucket.
	Probes       int `json:"probes"`
	ProbeAcked   int `json:"probe_acked"`
	ProbeMissing int `json:"probe_missing"`
}

// fakeVKFeedbackRecord is a leg's: when it sent each transport-wide
// number, and the buckets of what its feedback said.
type fakeVKFeedbackRecord struct {
	mu      sync.Mutex
	sent    [1 << 16]int64 // unix nanoseconds after the write, by number
	probe   [1 << 16]bool  // the number went on a padding-only probe
	lastFb  time.Time
	buckets []*FakeVKTWCC
	// end is one past the highest number a feedback named so far.
	end     uint16
	haveEnd bool
}

// stamp keeps when the packet with transport-wide number seq went out,
// and whether it was a padding-only probe.
func (f *fakeVKFeedbackRecord) stamp(seq uint16, at time.Time, probe bool) {
	f.mu.Lock()
	f.sent[seq] = at.UnixNano()
	f.probe[seq] = probe
	if probe {
		f.bucketLocked(at).Probes++
	}
	f.mu.Unlock()
}

func (f *fakeVKFeedbackRecord) bucketLocked(at time.Time) *FakeVKTWCC {
	start := at.Truncate(fakeVKTWCCBucket).Unix()
	if n := len(f.buckets); n > 0 && f.buckets[n-1].Unix == start {
		return f.buckets[n-1]
	}
	b := &FakeVKTWCC{Unix: start, FbGap: make([]int, fakeVKFbSteps+1), Abs: make([]int, fakeVKTWCCSteps+1)}
	f.buckets = append(f.buckets, b)
	return b
}

// statuses is the feedback's packet status symbols, one per packet from
// the base number on: 0 not received, 1 a small delta, 2 a large one.
func statuses(fb *rtcp.TransportLayerCC) []uint16 {
	out := make([]uint16, 0, fb.PacketStatusCount)
	for _, c := range fb.PacketChunks {
		switch c := c.(type) {
		case *rtcp.RunLengthChunk:
			for i := uint16(0); i < c.RunLength; i++ {
				out = append(out, c.PacketStatusSymbol)
			}
		case *rtcp.StatusVectorChunk:
			out = append(out, c.SymbolList...)
		}
	}
	if len(out) > int(fb.PacketStatusCount) {
		out = out[:fb.PacketStatusCount]
	}
	return out
}

// read takes one feedback packet the leg sent at at.
func (f *fakeVKFeedbackRecord) read(fb *rtcp.TransportLayerCC, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.bucketLocked(at)
	b.Feedback++
	if !f.lastFb.IsZero() {
		gap := at.Sub(f.lastFb)
		b.FbGaps++
		b.FbGapSumUS += gap.Microseconds()
		b.FbGap[min(int(gap/fakeVKFbStep), fakeVKFbSteps)]++
	}
	f.lastFb = at
	seq := fb.BaseSequenceNumber
	if f.haveEnd {
		if d := int16(seq - f.end); d > 0 {
			b.Unnamed += int(d)
		}
	}
	if end := seq + fb.PacketStatusCount; !f.haveEnd || int16(end-f.end) > 0 {
		f.end, f.haveEnd = end, true
	}
	arrival := int64(fb.ReferenceTime) * 64000 // µs
	next := 0
	var prevArrival, prevSent int64
	havePrev := false
	for _, s := range statuses(fb) {
		number := seq
		seq++
		switch s {
		case rtcp.TypeTCCPacketNotReceived:
			b.Missing++
			if f.probe[number] {
				b.ProbeMissing++
			}
			continue
		case rtcp.TypeTCCPacketReceivedSmallDelta, rtcp.TypeTCCPacketReceivedLargeDelta:
		default:
			havePrev = false
			continue
		}
		if next >= len(fb.RecvDeltas) {
			return
		}
		arrival += fb.RecvDeltas[next].Delta
		next++
		b.Received++
		if f.probe[number] {
			b.ProbeAcked++
		}
		sent := f.sent[number]
		if sent == 0 {
			havePrev = false
			continue
		}
		if havePrev {
			sendDelta := (sent - prevSent) / int64(time.Microsecond)
			if sendDelta > -fakeVKTWCCFar && sendDelta < fakeVKTWCCFar {
				d := (arrival - prevArrival) - sendDelta
				abs := d
				if abs < 0 {
					abs = -abs
				}
				b.Pairs++
				b.AbsSumUS += abs
				b.SignedSumUS += d
				if arrival == prevArrival {
					b.Zero++
				}
				b.Abs[min(int(abs/fakeVKTWCCStepUS), fakeVKTWCCSteps)]++
			}
		}
		prevArrival, prevSent, havePrev = arrival, sent, true
	}
}

// record is a copy of the buckets.
func (f *fakeVKFeedbackRecord) record() []FakeVKTWCC {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]FakeVKTWCC, 0, len(f.buckets))
	for _, b := range f.buckets {
		c := *b
		c.FbGap = append([]int{}, b.FbGap...)
		c.Abs = append([]int{}, b.Abs...)
		out = append(out, c)
	}
	return out
}

// sendRTP protects and writes one plain RTP packet to the leg, and keeps
// when it went out by its transport-wide number when it has one.
func (l *fakeVKLeg) sendRTP(raw []byte) {
	var h rtp.Header
	_, err := h.Unmarshal(raw)
	l.send(func(out *srtp.Context) ([]byte, error) { return out.EncryptRTP(nil, raw, nil) })
	if err != nil {
		return
	}
	if ext := h.GetExtension(fakeVKExtTWCC); len(ext) == 2 {
		l.twcc.stamp(uint16(ext[0])<<8|uint16(ext[1]), time.Now(), h.Padding)
	}
}
