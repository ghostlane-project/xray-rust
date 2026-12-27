# str0m 0.25.0: twelve patches for the olcRTC engine

1. A NACK is answered when no RTX is negotiated.
2. Video RED is a payload type of its own.
3. A send stream can keep its Mid and Rid on every packet.
4. A send stream says how many written packets it still holds.
5. A close inside SCTP's handshake still says DTLS's goodbye.
6. An offer numbers its lines as browsers do.
7. A packet that reaches no stream still has its transport-wide number acknowledged.
8. The transport-wide feedback names the SSRC of the last packet it registered.
9. A transport-wide feedback starts where the last one ended.
10. RTCP can go as pion's interceptors send it.
11. A new timestamp base on one SSRC is not jitter.
12. The answer to a NACK is taken up to a thousand packets late.

Source: the complete unchanged-version crates.io `str0m` **0.25.0** archive,
SHA256 `357c7e453c033c8bb59e912312f9f9ff07c2a9ce7268bcb94f0c828a5b47e58f`.
Upstream licenses and the published lockfile remain intact. `XRAY-PATCH.diff`
reconstructs the local source from that archive with zero fuzz. Run
`scripts/check-vendored-sources.sh` to verify the archive, exact reconstruction,
and the crate's library tests and the integration tests of the twelve patches
from an isolated copy. The olcRTC
engine (`olc/olc-rtc`) uses it through the workspace's `[patch.crates-io]`.

## Before the feedback patches: is the media on one path?

A carrier that is slow for the Rust client only is not necessarily a feedback
problem. On VK Calls (live, 2026-11-29) the Rust client moved 2.4 Mbps with a
p95 of 12 s in S2, while the Go engine in the same room minutes later moved
19.9 Mbps, and patches 7 to 11 changed nothing there. The cause was ICE:
str0m's ICE crate nominated the TURN relay pair first and the direct pair a
moment later, and went on checking both with USE-CANDIDATE
(`olc/vendor/is-0.12.0`, its patch 3). VK's SFU is ice-lite and sends on the
pair of the last request that carried USE-CANDIDATE, so it moved our media
between the direct path and the relay with every check. Of the transport-wide
numbers it stamped, about a third reached us on either path. To see it in a
capture, take every UDP and TCP flow between the client and the SFU's and the
TURN servers' addresses, not only the selected port. The signs are ChannelData
from a TURN server (first byte 0x40 to 0x7f) carrying the same SSRCs as the
direct RTP on the same local socket, and binding requests with USE-CANDIDATE
(STUN attribute 0x0025) on more than one pair; pion sends it twice, on one
pair. The client's log shows it too: `ICE nominated pair: relay` followed by
`direct udp (moved)`.

## A NACK is answered when no RTX is negotiated

Upstream resends a NACKed packet only on an RTX stream: a packet whose payload
type has no RTX payload type is marked not nackable when it goes out, and a
receive stream whose payload has no RTX sends no NACK (`suppress_nack`). With
RTX absent from the SDP, a lost packet is gone.

libwebrtc and pion answer such a NACK with the packet itself, on its own SSRC
and sequence number. pion's responder (interceptor 0.1.45,
`internal/rtpbuffer/packet_factory.go`) adds the RTX header only when the
stream has an RTX SSRC and payload type, and it sits innermost in the
interceptor chain, so the packet it resends is the one it stored: the same
header, transport-wide sequence number included, and the same payload.

The olcRTC engine writes KCP into video frames, and the carriers' SFUs forward
whatever they are offered. Where a video payload type is negotiated with
`nack` feedback and no RTX (the p2p lab pair's VP8, and any far end whose SDP
leaves RTX out), a packet lost on the upload cost its whole frame until KCP
resent it. Where no `nack` is negotiated at all (the Go engine's MAX carrier
registers VP8 with no feedback, `internal/engine/maxcalls/maxcalls.go:188-193`)
nothing is NACKed, with or without this patch.

The patch, keyed only on what was negotiated:

- `streams/send.rs`: a packet on a payload type with `nack` feedback stays
  nackable when that payload type has no RTX payload type, or the stream has
  no RTX SSRC. A NACK for it is answered with `NextPacketKind::ResendPlain`:
  the cached header and payload as they went the first time. A regular
  packet's cached header keeps the abs-send-time and transport-cc values it
  went with, and a plain resend sets neither again, so the bytes and the SRTP
  index are the original's. RTX padding never takes such a packet; it pads
  with a blank packet instead.
- `session.rs`: a transport-cc number is registered only when the packet took
  a new one, so a plain resend registers nothing.
- `streams/mod.rs` and `change/sdp.rs`: a receive stream with no RTX sends
  NACKs when its payloads take them (`a=rtcp-fb:<pt> nack`).

With RTX negotiated nothing changes: the resend goes on the RTX stream as
upstream sends it. The direct API's streams declared without an RTX SSRC on
an RTX-capable payload type now resend plainly; upstream reached
`expect("Should have RTX SSRC for resends")` there.

`tests/nack.rs` `nack_without_rtx_resends_the_packet_on_its_own_ssrc` loses one
packet on a stream with no RTX and checks that the receiver gets it again on
its own SSRC, byte for byte, with nothing sent on any other SSRC. Before the
patch it panicked at that `expect`.

## Video RED is a payload type of its own

Upstream knows RED (RFC 2198) for audio only. It builds payload parameters for
the rtpmaps that are audio codecs, video codecs or telephone-event, and hangs a
`red` payload type on the audio codec its fmtp names. `red` on a video line is
neither: it gets no parameters, and RTP at a payload type without parameters is
dropped before `Event::RtpPacket`.

VK Calls' SFU forwards a participant's camera wrapped in RED. Its offer names
it on every receive slot, with an RTX of its own and no fmtp:

    a=rtpmap:104 red/90000
    a=rtpmap:105 rtx/90000
    a=fmtp:105 apt=104

pion registers `video/red` as a codec like any other, and the Go engine's
reader takes the primary block out of each packet
(`internal/transport/vp8channel/rtp_reader.go`, `common.REDPrimary`). The Rust
engine's reader does the same (`olc-vp8channel`, `red_primary`), so all it
needs of str0m is the packet as it came.

The patch gives such a `red` parameters of its own, in RTP mode's terms a codec
whose payload str0m never looks into:

- `sdp/data.rs` (`MediaLine::rtp_params`): a `red` rtpmap of a video section is
  kept, with the RTX whose `apt` names it and its rtcp-fb lines. Audio sections
  are read as before.
- `format/codec_config.rs` (`all_for_kind`): such an entry counts as video, so
  a video line written by this end names it too.
- `session.rs` (`handle_rtp`): a frame-mode session has no depacketizer for
  RED (`CodecDepacketizer::from` panics on it), so there a packet at such a
  payload type is dropped, as it was when it had no parameters.

It is opt-in: negotiation keeps a remote payload type only when the local
table has a matching entry, and none of upstream's `enable_*` adds `red` for
video. A session asks for it with
`CodecConfig::add_config(pt, Some(rtx), Codec::Red, Frequency::NINETY_KHZ, None, FormatParams::default())`
(`olc-rtc`: `media::CodecLine::video_red`). Without that entry nothing changes.
`Codec::Red` stays neither `is_audio()` nor `is_video()`, and audio RED stays a
property of its codec (`PayloadParams::red`).

What reaches `Event::RtpPacket` is the RED packet: its own payload type in the
header, the RED header first in the payload. A lost one is NACKed and comes
back over its RTX, unwrapped by str0m as any RTX is. Writing video RED is not
part of this: the frame API has no packetizer for it, and in RTP mode a caller
writes whatever bytes it likes at the payload type.

`tests/red.rs`, module `video`: `video_red_is_negotiated_and_reaches_the_packet_event`
(both ends hold `red` at 104 with RTX 105 after an offer and answer, 20 packets
arrive as written), `a_lost_video_red_packet_is_resent_over_its_rtx`, and
`a_frame_mode_receiver_drops_video_red`. Without the `sdp/data.rs` line the
first two fail (the line's remote payload types hold no 104; the lost packet
never arrives again); without the `session.rs` guard the third panics in
`CodecDepacketizer::from`.

The answering end of those tests starts with `red` at other numbers than the
offer's, on purpose. str0m looks an incoming packet's payload type up in the
whole local table, entries no description has confirmed included, so an
unpatched session does hand RED up when its own table happens to hold `red`
at the very number the far end sends. That is a coincidence of numbers, not a
negotiation: with the patch the table takes the number the description names.

## A send stream can keep its Mid and Rid on every packet

Upstream writes the Mid and Rid header extensions on a stream's packets until
an RTCP receiver report names the stream's SSRC, then leaves them out: the
receiver has shown that it bound the SSRC (libwebrtc's rule,
`rtp_sender.cc`). The first report comes right behind the first packet, so in
practice only the first packets carry them.

VK Calls' SFU is never told an SSRC: the answer it is sent declares the layers
by rid alone (`a=rid:l send`, no `a=ssrc`), and the Go engine installs an
interceptor that writes the mid and the rid on every packet it publishes
(`internal/engine/vkcalls/stamp.go`, `sdesStamper`).

The patch adds a switch to the send stream, off by default:

- `streams/send.rs`: `StreamTx::set_mid_rid_on_every_packet(bool)`. On, the
  stream is treated as one the receiver has not bound: every packet carries
  the Mid and the Rid, every RTX packet the Mid (the repaired Rid is on each
  of those in any case). Off, nothing changes.

One thing upstream does already and the patch leaves alone: a stream that has
an RTX SSRC never records the report for its main SSRC (`handle_rtcp` looks at
the RTX SSRC first and at the main one only when there is no RTX), so such a
stream stamps every main packet without the switch. The switch does not rely
on that.

`tests/rtp-direct-mid-rid.rs` `mid_and_rid_stay_on_every_packet_when_kept`
sends six seconds of video on a stream with a rid and no RTX, once as
upstream (the first packet carries both, the last neither) and once with the
switch (every packet carries both). Before the patch the second half fails.

## A send stream says how many written packets it still holds

`StreamTx::write_rtp` puts a packet in the stream's send queue, a `VecDeque`
with no bound, and `Rtc::poll_output` takes it out. An owner that polls as
fast as packets are written never sees the queue; one that cannot does. The
olcRTC engine's ICE-TCP path stops polling while a socket has part of a frame
left to take (pion's write blocks there), so on a link slower than its writer
the difference stayed in this queue and grew without end. Upstream's
`StreamTx::queue_info` is a sample taken at the pacer's last update: it is
stale exactly while the owner is not polling.

The patch adds a read, nothing else:

- `streams/send_queue.rs`: `SendQueue::len`.
- `streams/send.rs`: `StreamTx::queued_packets()`, the number of packets
  written and not yet handed out (resends and padding are not in it).

`olc-rtc`'s `media::SendLine::write` reads it under the same lock as the
write and refuses the batch that would pass its bound
(`media::SEND_BACKLOG_PACKETS`). No behaviour of str0m changes.

`tests/rtp-direct-mid-rid.rs` `a_stream_counts_the_packets_it_holds` writes
five packets (the count is 5), runs the session for a second (the count is 0,
five packets arrived).

## A close inside SCTP's handshake still says DTLS's goodbye

Upstream's `Rtc::close` (`start_close`) queues the RTCP BYEs, asks the SCTP
association to shut down, and then starts DTLS's close_notify. sctp-proto
0.10.8 refuses to shut down an association that is not established
(`Association::shutdown`: `ErrShutdownNonEstablished`), and `start_close`
returned that refusal with `?`: the state stayed as it was and no
close_notify was ever queued. A peer connection closed in the few
milliseconds between DTLS connecting and SCTP's COOKIE-ACK therefore said
nothing, and the far end learnt of it only when its ICE timed out (seen in
olc-vkcalls' fake SFU: its peer had not ended 8 s after the client's closed;
merge item 4 of wave 2). pion closes its SCTP association and its DTLS
connection independently, so its far end hears the close either way.

The patch, `lib.rs` `start_close`: SCTP's refusal is logged at debug and
dropped; the state becomes `Closing` and the close_notify goes out as for an
established association. An established association shuts down as before.

`tests/dtls-close.rs` `a_close_inside_the_sctp_handshake_still_says_goodbye`
connects DTLS, starts SCTP on both sides and closes before anything of the
association has gone out; the far end must see `Event::Closed`. Before the
patch `close()` returned `Sctp(Proto(ErrShutdownNonEstablished))`.

## An offer numbers its lines as browsers do

Upstream gives each line an offer adds a random three-character Mid. Chrome
and pion number them `0`, `1`, `2`, ... MTS Link's SFU parses every Mid of an
offer as an integer: given str0m's it answers the join with `400 SDP
validation error: can't parse mid 7GO reason strconv.Atoi` (Ghostlane 1.0.475
on an iPhone, 2026-11-18). The Mid also travels in each RTP packet's
`sdes:mid` extension, so rewriting the posted text would not be enough.

The patch: `SdpApi::new_mid` takes the lowest decimal number that no line of
the session, nor of the pending changes, has. A line the far end offered
keeps its own Mid; only the lines this side adds are numbered.

`src/change/sdp.rs` `offered_lines_have_decimal_mids` offers a video line, an
audio line and a data channel and expects the Mids `0`, `1` and `2`.

## A packet that reaches no stream still has its transport-wide number acknowledged

Upstream registers a packet's transport-wide number (draft-holmer-rmcat
transport-wide-cc) only once the packet has a receive stream: one on an SSRC
the SDP does not name and that carries no Mid to discover a stream by, or one
at a payload type that has no parameters, is dropped first
(`No mid/SSRC for header`, `No payload params`). Its number never appears in
the transport-wide feedback, so the sender reads it as lost.

A sender-side estimator raises what it sends a receiver by probing: libwebrtc's
pacer, and the SFUs built on it, send padding-only packets with transport-wide
numbers and read the answer from the feedback. pion's feedback names every
packet that carries the number (its TWCC interceptor reads each SRTP stream,
declared or not). On the VK fake SFU (`olc/interop`, `OLC_FAKE_VK_PROBE=50
OLC_FAKE_VK_PROBE_SSRC=unannounced`) the Go engine's feedback named 1300 of
1300 probes on an unannounced SSRC received; the Rust client's named none
(1167 reported missing, the rest never named). On the slot's RTX SSRC both
named every probe.

The patch, `session.rs` `register_twcc_only`, at both drops: a packet with a
transport-wide number is authenticated (SRTP, with its SSRC's highest sequence
number for the rollover counter, which is kept), handed up raw as the packets
that reach the register are, and its number registered; a replay is left out,
and a forged packet registers nothing and moves no rollover counter. Those
sequence numbers are kept apart from the streams' (at most 32 SSRCs), so such a
packet takes no place in the replay window of a stream discovered later
(`tests/early-rtx-padding.rs` `invalid_or_nonpadding_packets_do_not_create_receive_history`,
whose first block now expects the first of its authenticated packets reported
received and the rest left out as its replays). Nothing else of such a packet
changes: no stream, no media event, no NACK.

`tests/twcc-unmapped.rs`: padding and media on an unannounced SSRC, across the
RTP rollover, reordered and replayed, in frame and RTP mode, are reported
received and handed up raw once each, and none as media
(`an_unannounced_ssrcs_numbers_are_reported_received`); a named SSRC's packet
at a payload type with no parameters is reported received
(`a_known_ssrcs_packet_at_a_payload_type_without_parameters_is_reported_received`);
a forged packet is not, and does not move the rollover counter
(`a_forged_packet_is_not_reported_and_keeps_the_rollover`, whose valid packets
after the forged one are reported). Before the patch all three failed: no
number of a packet that reaches no stream was reported.

## The transport-wide feedback names the SSRC of the last packet it registered

Upstream fills a transport-wide feedback packet's media SSRC with
`Streams::first_ssrc_remote`: the first key of a `HashMap` of receive streams,
whichever its random hasher gives first, for the whole session. libwebrtc's
`RemoteEstimatorProxy` and pion's `twcc.Recorder` (interceptor 0.1.45,
`pkg/twcc/twcc.go` `Record`) name the SSRC of the last packet they recorded:
in practice the video a consumer is forwarded. An SFU that keeps an estimate
per forwarded stream and finds it by that SSRC applies upstream's feedback to
whatever stream the hash gave, the audio for one.

On the VK fake SFU (`olc/interop`) every feedback of the Go engine named the
camera's SSRC (1037 of 1037); every feedback of the Rust client named the audio
mix's (1523 of 1523). The answers of the two were the same line for line.

The patch, `session.rs`: the session keeps the SSRC of the last packet whose
transport-wide number was registered (by a stream, or by
`register_twcc_only`), as it arrived (an RTX packet's own SSRC, as pion
records it), and `create_twcc_feedback` names it; upstream's choice remains
for a feedback before any packet. The sender SSRC is unchanged.

`tests/twcc-unmapped.rs` `the_feedback_names_the_last_packets_ssrc`: a
packet on the stream the offer names, then one on an SSRC it does not name;
each next feedback names that packet's SSRC. Before the patch the second still
named the first stream.

## A transport-wide feedback starts where the last one ended

Upstream starts each transport-wide feedback packet at its first unreported
arrival. A number lost after the last arrival one feedback names and before
the first the next one names is named by neither: not received, not lost.
libwebrtc's `RemoteEstimatorProxy` and pion's `twcc.Recorder` (interceptor
0.1.45, `pkg/twcc/twcc.go` `maybeBuildFeedbackPacket`) start the next
feedback where the last one ended, so that number is reported lost; pion
names at most `maxMissingSequenceNumbers` (0x7ffe) numbers before the first
arrival.

On the VK fake SFU (`olc/interop`, `OLC_FAKE_VK_FORWARD_LOSS=20`, S2) the Go
engine's feedback left 0 numbers unnamed between two feedbacks; the Rust
client's left 307.

The patch, `rtp/rtcp/twcc.rs`: `TwccRecvRegister` keeps one past the highest
number a report has named (`next_report`), and `build_report` starts a report
there when that is before the first unreported arrival (at most
`MAX_LEADING_MISSING`, 0x7ffe, numbers before it), naming the numbers between
missing; a late arrival before it is reported from itself, as upstream.

`rtp/rtcp/twcc.rs` tests `a_loss_between_two_reports_is_named_missing` (a
loss between two reports is named missing, a late arrival reported from
itself, the next report starting after the highest number named) and
`a_long_loss_between_two_reports_is_named_up_to_a_bound`. Before the patch
both failed: the second report started at its first arrival.

## RTCP can go as pion's interceptors send it

`RtcConfig::set_pion_rtcp(true)` (default false) sends RTCP as pion's default
interceptors do (interceptor 0.1.45): every receive stream's report in a
receiver report of its own, once a second, under a sender SSRC drawn for that
stream (`pkg/report` `receiverStream`), never stacked into a sender report;
a sender report alone, with no source description; no extended report (no
RRTR, so no DLRR either); the transport-wide feedback every 100 ms
(`pkg/twcc` `SenderInterceptor`'s interval) under a sender SSRC drawn for the
session; and one RTCP packet a datagram, as each of pion's writes is.
Upstream stacks receivers' blocks into its sender reports, sends a source
description with each and an RRTR with each receiver report, names the
feedback's sender by a send stream's SSRC and sends it every 50 ms.

On the VK fake SFU the Go engine sent receiver reports, sender reports and
transport-wide feedback alone, the feedback under an SSRC of no stream; the
Rust client sent RRTRs (411 over S2), source descriptions (137) and its
receivers' blocks inside sender reports (1 receiver report), its feedback
under its own stream's SSRC. A live SFU (VK Calls) answered the two
differently from the first seconds.

The patch: `config.rs` (the switch), `streams/receive.rs`
`create_rr_and_update` (the stream's own receiver report, under an SSRC drawn
on first use, none before the stream's first packet, no RRTR),
`streams/send.rs` `create_sr_and_update` (no source description),
`session.rs` (no DLRR, the feedback's sender SSRC drawn once, its 100 ms
interval, `Rtcp::write_one_packet` in place of `write_packet`) and
`rtp/rtcp/mod.rs` `write_one_packet` (the first packet of the queue that is
not empty, alone, unmerged). The SSRCs are drawn only with the switch on:
a draw moves the random sequence other values come from.

`rtp/rtcp/mod.rs` test `write_one_packet_writes_one_unmerged`.

## A new timestamp base on one SSRC is not jitter

Upstream's interarrival jitter (RFC 3550 A.8) takes every pair of packets of
a stream. A relay that switches what it forwards on one SSRC (an SFU's audio
mix, one source then another) moves the RTP timestamps by up to 2^31 between
two packets; the difference to the arrival gap, thousands of seconds, enters
the jitter, and the receiver reports jitter of about 10^8 for a stream with
none. pion's `receiverStream` takes the same pairs, with no wrap handling.

The patch, `streams/register.rs` `ReceiverRegister::update_time`: a
difference over `MAX_JITTER_STEP_US` (10 s) between the arrival gap and the
timestamps' gap is taken as a new timestamp base: the next packet is measured
from this one and the jitter keeps its value.

`streams/register.rs` test `a_new_timestamp_base_is_not_jitter`: 20 packets
at a steady pace, then 20 more a billion timestamps away at the same pace;
the jitter stays 0. Before the patch it was about 1.8 * 10^7 (an RFC 3550 jitter
in RTP units).

## The answer to a NACK is taken up to a thousand packets late

Upstream remembers the last 100 packets of a receive stream
(`streams/register_nack.rs`, `MAX_MISORDER`). A packet with more than that
behind it is refused as a duplicate, on its own SSRC and on the RTX one, and
is not asked for again. That is meant as a bound on reordering, and it is also
how long the answer to a NACK has to arrive: the request goes out up to 33 ms
after the gap (`NACK_MIN_INTERVAL`), the answer comes a round trip later, and
by then a stream of 28 Mbit/s, about 3,000 packets a second, is 100 packets
further after 34 ms. At such a rate every repair the relay sent was dropped on
arrival. The reader above it holds a gap open for 300 ms, 900 packets at that
rate.

The patch, `streams/register_nack.rs`: the window is 1,000 packets. The
buffer of the packets' states starts with its old 101 entries and grows, as a
gap has more packets behind it, up to 1,001 (24 KB), so a stream without such
a gap holds what it did. Everything else goes by the window and stays: a
request is repeated five times at most, a round trip apart.

`streams/register_nack.rs` tests: `the_answer_to_a_nack_is_taken_behind_a_thousand_packets`
(a packet 900 late is new, is asked for again until it comes, and one behind
the window is refused as before) and
`a_stream_without_a_long_gap_holds_the_small_buffer`.
`nack_window_reuse_clears_retry_state` is upstream's, with the buffer's new
length.
