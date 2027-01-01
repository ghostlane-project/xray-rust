//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.

package telemostfake

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"

	"github.com/openlibrecommunity/olcrtc/internal/engine"
	"github.com/openlibrecommunity/olcrtc/internal/engine/goolom"
)

// vp8Packet is a one-packet VP8 frame: its descriptor and its first byte.
func vp8Packet(keyframe bool) []byte {
	first := byte(1)
	if keyframe {
		first = 0
	}
	return []byte{0x10, first, 2, 3}
}

func TestForwardsOneKeyframeInTen(t *testing.T) {
	var f Forwarder
	now := time.Unix(0, 0)
	for i := range 30 {
		got := f.Packet(vp8Packet(true), true, now)
		if want := i%10 == 0; got != want {
			t.Fatalf("keyframe %d forwarded = %v", i, got)
		}
		now = now.Add(time.Second)
	}
	if f.Keyframes != 30 || f.ForwardedKeyframes != 3 {
		t.Fatalf("%d of %d keyframes forwarded", f.ForwardedKeyframes, f.Keyframes)
	}
}

func TestForwardsNothingForAMomentAfterAKeyframe(t *testing.T) {
	var f Forwarder
	now := time.Unix(0, 0)
	// A keyframe of two packets goes whole.
	if !f.Packet(vp8Packet(true), false, now) || !f.Packet([]byte{0x00, 9}, true, now) {
		t.Fatal("the first keyframe did not go whole")
	}
	for after, want := range map[time.Duration]bool{
		time.Millisecond: false, QuietAfterKeyframe - time.Millisecond: false, QuietAfterKeyframe: true,
	} {
		if got := f.Packet(vp8Packet(false), true, now.Add(after)); got != want {
			t.Errorf("a frame %s after a keyframe forwarded = %v", after, got)
		}
	}
	// One that is dropped quiets nothing, and takes its other packets with it.
	later := now.Add(time.Second)
	if f.Packet(vp8Packet(true), false, later) || f.Packet([]byte{0x00, 9}, true, later) {
		t.Fatal("the second keyframe went")
	}
	if !f.Packet(vp8Packet(false), true, later) {
		t.Fatal("a dropped keyframe held the track")
	}
}

// The Go engine in both roles: two guests of one room, each hearing the
// other's track through the relay.
func TestTwoGoEnginesHearEachOther(t *testing.T) {
	hub, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	room := hub.Open()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var heard [2]atomic.Int64
	var tracks [2]*webrtc.TrackLocalStaticSample
	for i, name := range []string{"one", "two"} {
		g := room.Guest(name)
		s, err := goolom.New(ctx, engine.Config{URL: g.URL, Token: g.Token, Extra: g.Extra, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		video, ok := s.(engine.VideoTrackCapable)
		if !ok {
			t.Fatal("goolom has no video tracks")
		}
		video.SetVideoTrackHandler(func(track *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
			go func() {
				for {
					if _, _, err := track.ReadRTP(); err != nil {
						return
					}
					heard[i].Add(1)
				}
			}()
		})
		tracks[i], err = webrtc.NewTrackLocalStaticSample(
			webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000}, "video-"+name, "stream-"+name)
		if err != nil {
			t.Fatal(err)
		}
		if err := video.AddVideoTrack(tracks[i]); err != nil {
			t.Fatal(err)
		}
		if err := s.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
	}
	tick := time.NewTicker(time.Second / 60)
	defer tick.Stop()
	for heard[0].Load() < 30 || heard[1].Load() < 30 {
		select {
		case <-ctx.Done():
			t.Fatalf("heard %d and %d packets: %+v", heard[0].Load(), heard[1].Load(), room.State())
		case <-tick.C:
		}
		for _, track := range tracks {
			_ = track.WriteSample(media.Sample{Data: []byte{1, 2, 3, 4}, Duration: time.Second / 60})
		}
	}
	if st := room.State(); len(st.Strays) != 0 || len(st.Refused) != 0 || len(st.Joins) != 2 {
		t.Fatalf("the room saw %+v", st)
	}
}
