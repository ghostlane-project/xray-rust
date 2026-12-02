//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// Golden vectors for the Rust port (olc/olc-dion in the xray-rust fork) of the
// DION engine. An overlay file: regen.sh copies it into a clean checkout of
// the pin. Nothing here reaches the service.

package dion

import (
	"testing"

	"github.com/openlibrecommunity/olcrtc/internal/zzvectors"
)

const zzGenerator = "internal/engine/dion/zz_vectors_test.go"

type zzConstants struct {
	JoinWaitMS         int64  `json:"join_wait_ms"`
	AnswerWaitMS       int64  `json:"answer_wait_ms"`
	ICEWaitMS          int64  `json:"ice_wait_ms"`
	SpeakersAfterICEMS int64  `json:"speakers_after_ice_ms"`
	StatFirstMS        int64  `json:"stat_first_ms"`
	StatEveryMS        int64  `json:"stat_every_ms"`
	ScreenRetryMS      int64  `json:"screen_retry_ms"`
	StallAfterMS       int64  `json:"stall_after_ms"`
	StaleExpiryMS      int64  `json:"stale_expiry_ms"`
	ConnectedWaitMS    int64  `json:"connected_wait_ms"`
	ReadIdleMS         int64  `json:"read_idle_ms"`
	HandshakeWaitMS    int64  `json:"handshake_wait_ms"`
	WriteWaitMS        int64  `json:"write_wait_ms"`
	CloseFrameWaitMS   int64  `json:"close_frame_wait_ms"`
	LeaveWaitMS        int64  `json:"leave_wait_ms"`
	MaxReconnects      int    `json:"max_reconnects"`
	VideoPT            int    `json:"video_pt"`
	AudioPT            int    `json:"audio_pt"`
	BodyLimit          int    `json:"body_limit"`
	ZipLimit           int    `json:"zip_limit"`
	ErrorLimit         int    `json:"error_limit"`
	EventsBuffer       int    `json:"events_buffer"`
	ProductVersion     string `json:"product_version"`
	SubscriptionVer    string `json:"subscription_version"`
}

func TestZZVectors(t *testing.T) {
	zzvectors.WriteEngine(t, "dion/constants.json", zzGenerator,
		[]string{
			"internal/engine/dion/dion.go:51-79 (the limits, the payload types and the waits)",
			"internal/engine/dion/signal.go:56-82 (the versions, the buffer and the signalling waits)",
			"internal/engine/dion/zip.go:15 (the decoded body's bound)",
		},
		zzConstants{
			JoinWaitMS:         joinWait.Milliseconds(),
			AnswerWaitMS:       answerWait.Milliseconds(),
			ICEWaitMS:          iceWait.Milliseconds(),
			SpeakersAfterICEMS: speakersAfterICE.Milliseconds(),
			StatFirstMS:        statFirst.Milliseconds(),
			StatEveryMS:        statEvery.Milliseconds(),
			ScreenRetryMS:      screenRetry.Milliseconds(),
			StallAfterMS:       stallAfter.Milliseconds(),
			StaleExpiryMS:      staleExpiry.Milliseconds(),
			ConnectedWaitMS:    connectedWait.Milliseconds(),
			ReadIdleMS:         readIdle.Milliseconds(),
			HandshakeWaitMS:    handshakeWait.Milliseconds(),
			WriteWaitMS:        writeWait.Milliseconds(),
			CloseFrameWaitMS:   closeFrameWait.Milliseconds(),
			LeaveWaitMS:        leaveWait.Milliseconds(),
			MaxReconnects:      maxReconnects,
			VideoPT:            videoPayloadType,
			AudioPT:            audioPayloadType,
			BodyLimit:          bodyLimit,
			ZipLimit:           maxZipBody,
			ErrorLimit:         errorLimit,
			EventsBuffer:       eventsBuffer,
			ProductVersion:     productVersion,
			SubscriptionVer:    subscriptionVersion,
		})
}
