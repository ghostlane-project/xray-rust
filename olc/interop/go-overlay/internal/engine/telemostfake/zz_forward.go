//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.

package telemostfake

import (
	"time"

	"github.com/pion/rtp/codecs"
)

const (
	// OneKeyframeIn is how many of a track's keyframes the relay forwards
	// one of.
	OneKeyframeIn = 10
	// QuietAfterKeyframe is how long nothing of a track is forwarded after a
	// keyframe that was.
	QuietAfterKeyframe = 300 * time.Millisecond
)

// Forwarder decides what the relay forwards of one published VP8 track: of
// its keyframes one in ten, nothing for a moment after one it forwards, and
// everything else at once. A whole frame goes or does not.
type Forwarder struct {
	// Frames and Keyframes are what the publisher sent, Forwarded and
	// ForwardedKeyframes what went on.
	Frames, Keyframes, Forwarded, ForwardedKeyframes int

	drop, keyframe bool
	quietUntil     time.Time
}

// Packet says whether one RTP payload of the track goes on; marker ends its
// frame.
func (f *Forwarder) Packet(payload []byte, marker bool, now time.Time) bool {
	var vp8 codecs.VP8Packet
	data, err := vp8.Unmarshal(payload)
	if err != nil {
		return false
	}
	if vp8.S == 1 && vp8.PID == 0 && len(data) > 0 {
		f.Frames++
		f.keyframe = data[0]&1 == 0
		f.drop = now.Before(f.quietUntil)
		if f.keyframe {
			f.drop = f.drop || f.Keyframes%OneKeyframeIn != 0
			f.Keyframes++
		}
		if !f.drop {
			f.Forwarded++
			if f.keyframe {
				f.ForwardedKeyframes++
			}
		}
	}
	if marker && f.keyframe && !f.drop {
		f.quietUntil = now.Add(QuietAfterKeyframe)
	}
	return !f.drop
}
