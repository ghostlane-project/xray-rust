// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! The offer DION's SFU takes (`internal/engine/dion/offer.go`): the fixed
//! 17-line layout Chrome makes for it, the five negotiated data channels,
//! the descriptors that name the lines, and the text as it is posted.
//!
//! The Go engine's offer is pion's; this one is str0m's, brought to what
//! Go posts in the places where str0m says something else (see
//! [`as_posted`]). On the camera line (mid 12) the offer has one SSRC and
//! no `a=ssrc-group:FID`: pion negotiates no RTX, and str0m adds an RTX
//! SSRC even with no RTX payload type. The live service accepted that
//! offer (the Task 1 spike), together with a camera line that keeps its
//! mid in every packet (`olc_rtc::media::SendLine::keep_mid_rid`, set where
//! the camera's packets are written, with [`CAMERA_SEND_MID`]). Which of
//! the two the service needs is not known: keep both.

use olc_rtc::media::{with_codecs, with_extensions, CodecLine};
use olc_rtc::str0m::change::SdpPendingOffer;
use olc_rtc::str0m::channel::ChannelConfig;
use olc_rtc::str0m::format::{Codec, FormatParams};
use olc_rtc::str0m::media::{Direction, MediaKind, Mid};
use olc_rtc::str0m::rtp::Extension;
use olc_rtc::str0m::{Rtc, RtcConfig};
use serde::Serialize;

use crate::{Error, AUDIO_PAYLOAD_TYPE, VIDEO_PAYLOAD_TYPE};

/// One line of the offer as DION is told of it (`transceiverDesc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Transceiver {
    /// The line's mid, as text.
    pub transceiver_id: String,
    /// The session the line belongs to; the engine posts none.
    pub session_id: String,
    /// `"SendOnly"` or `"RecvOnly"`.
    pub direction: &'static str,
    /// The line's kind in DION's words.
    pub ctype: &'static str,
}

/// One negotiated data channel as DION is told of it (`dataChannelDesc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Channel {
    /// The channel's id.
    pub id: u16,
    /// The channel's label.
    pub label: &'static str,
}

/// One line of the layout (`linePlan`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line {
    /// Video, else audio.
    pub video: bool,
    /// Send only, else receive only.
    pub send: bool,
    /// DION's name of the line's kind.
    pub ctype: &'static str,
}

const fn line(video: bool, send: bool, ctype: &'static str) -> Line {
    Line { video, send, ctype }
}

/// The 17 lines in order; a line's index is its mid (`layout`).
pub const LAYOUT: [Line; 17] = [
    line(true, false, "Video"),
    line(true, false, "Video"),
    line(true, false, "Video"),
    line(true, false, "Video"),
    line(true, false, "Video"),
    line(true, false, "Video"),
    line(true, false, "Video"),
    line(true, false, "Video"),
    line(true, false, "Video"),
    line(false, false, "Audio"),
    line(false, true, "Audio"),
    line(false, true, "AudioScreenSharing"),
    line(true, true, "Video"),
    line(true, true, "ScreenSharing"),
    line(true, false, "ScreenSharing"),
    line(true, false, "Video"),
    line(true, false, "Padding"),
];

/// The line the client publishes its camera on (`cameraSendMid`). Its
/// packets keep the mid (`SendLine::keep_mid_rid`).
pub const CAMERA_SEND_MID: usize = 12;
/// The line the server publishes its screen share on (`screenSendMid`).
pub const SCREEN_SEND_MID: usize = 13;
/// The line the client receives the server's screen share on
/// (`screenRecvMid`).
pub const SCREEN_RECV_MID: usize = 14;
/// The audio receive line (`audioRecvMid`).
pub const AUDIO_RECV_MID: usize = 9;
/// The camera slots a server receives its peers on, in the order it hands
/// them out (`slotMids`).
pub const SLOT_MIDS: [usize; 9] = [1, 2, 3, 4, 5, 6, 7, 8, 0];
/// The five negotiated data channels, as (label, id) (`dataChannels`).
pub const CHANNELS: [(&str, u16); 5] = [
    ("vad", 0),
    ("stats", 1),
    ("speed", 2),
    ("video_quality", 3),
    ("media_messages", 4),
];

/// The stream and track ids of the published camera (pion's order: the
/// track `video` in the stream `olcrtc`).
const CAMERA_STREAM: &str = "olcrtc";
const CAMERA_TRACK: &str = "video";

/// The channels as DION is told of them (`dataChannels`).
#[must_use]
pub fn channels() -> Vec<Channel> {
    CHANNELS
        .iter()
        .map(|&(label, id)| Channel { id, label })
        .collect()
}

/// `descriptors`: each line by the mid it has, the session id the engine
/// posts (`""`: Go names none) in every one.
#[must_use]
pub fn descriptors(session_id: &str) -> Vec<Transceiver> {
    LAYOUT
        .iter()
        .enumerate()
        .map(|(mid, l)| Transceiver {
            transceiver_id: mid.to_string(),
            session_id: session_id.to_owned(),
            direction: if l.send { "SendOnly" } else { "RecvOnly" },
            ctype: l.ctype,
        })
        .collect()
}

/// The peer connection's settings as the SFU expects them (`newAPI`): VP8
/// at 96 and opus at 111 (`minptime=10;useinbandfec=1`) and the four
/// header extensions pion registers, under pion's ids. str0m gives VP8
/// `goog-remb`, `ccm fir`, `nack`, `nack pli` and `transport-cc`, and opus
/// `transport-cc`, as Go's offer has them. No RTX payload type.
#[must_use]
pub fn tune(config: RtcConfig) -> RtcConfig {
    let codecs = [
        CodecLine::video(
            VIDEO_PAYLOAD_TYPE,
            None,
            Codec::Vp8,
            FormatParams::default(),
        ),
        CodecLine::opus(
            AUDIO_PAYLOAD_TYPE,
            FormatParams {
                min_p_time: Some(10),
                use_inband_fec: Some(true),
                ..FormatParams::default()
            },
        ),
    ];
    let extensions = [
        (1, Extension::RtpMid),
        (2, Extension::RtpStreamId),
        (3, Extension::RepairedRtpStreamId),
        (4, Extension::TransportSequenceNumber),
    ];
    with_extensions(with_codecs(config, &codecs), &extensions)
}

/// The offer of one join, and what the join needs of it.
pub struct Offer {
    /// The offer as it is posted ([`as_posted`]): no candidate in it.
    pub sdp: String,
    /// The line the camera is published on.
    pub camera: Mid,
    /// The line the server's screen share is published on.
    pub screen: Mid,
    pending: SdpPendingOffer,
}

impl Offer {
    /// str0m's half of the exchange, which takes the answer.
    #[must_use]
    pub fn into_pending(self) -> SdpPendingOffer {
        self.pending
    }
}

impl std::fmt::Debug for Offer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The text holds the ICE password.
        f.debug_struct("Offer")
            .field("camera", &self.camera)
            .field("screen", &self.screen)
            .finish_non_exhaustive()
    }
}

/// `buildPeer` and `createOffer`: the 17 lines in order, the camera
/// published as the track `video` of the stream `olcrtc`, and the five
/// negotiated data channels (one `m=application` line, after the 17).
///
/// # Errors
/// [`Error::LayoutDrift`] when str0m's mids are not 0 to 16 in order;
/// [`Error::Peer`] when str0m makes no offer.
pub fn lay_out(rtc: &mut Rtc) -> Result<Offer, Error> {
    let mut api = rtc.sdp_api();
    let mut mids = Vec::with_capacity(LAYOUT.len());
    for (i, l) in LAYOUT.iter().enumerate() {
        let kind = if l.video {
            MediaKind::Video
        } else {
            MediaKind::Audio
        };
        let dir = if l.send {
            Direction::SendOnly
        } else {
            Direction::RecvOnly
        };
        mids.push(if i == CAMERA_SEND_MID {
            api.add_media(
                kind,
                dir,
                Some(CAMERA_STREAM.to_owned()),
                Some(CAMERA_TRACK.to_owned()),
                None,
            )
        } else {
            api.add_media(kind, dir, None, None, None)
        });
    }
    for &(label, id) in &CHANNELS {
        api.add_channel_with_config(ChannelConfig {
            label: label.to_owned(),
            negotiated: Some(id),
            ..ChannelConfig::default()
        });
    }
    in_order(mids.iter().map(|m| &**m))?;
    let Some((offer, pending)) = api.apply() else {
        return Err(Error::Peer {
            step: "offer",
            cause: "no offer was made".to_owned(),
        });
    };
    Ok(Offer {
        sdp: as_posted(&offer.to_sdp_string()),
        camera: mids[CAMERA_SEND_MID],
        screen: mids[SCREEN_SEND_MID],
        pending,
    })
}

/// The mids are `"0"`, `"1"`, … `"16"`, one for each line of [`LAYOUT`], in
/// that order: DION is told of the lines by their mids.
fn in_order<'a>(mids: impl ExactSizeIterator<Item = &'a str>) -> Result<(), Error> {
    if mids.len() != LAYOUT.len() || mids.enumerate().any(|(i, m)| m != i.to_string()) {
        return Err(Error::LayoutDrift);
    }
    Ok(())
}

/// The offer as it goes to the call: str0m's text, brought to what the Go
/// engine posts (`dion/offer.sdp`) in the places where str0m says
/// something else about the guest:
///
/// - the origin names no user (`o=- …`);
/// - a line that only receives declares no stream: str0m gives every line
///   an `a=msid` and SSRCs, and the call counts what a guest publishes;
/// - no line has an `a=ssrc-group:FID` or the RTX SSRC it names: pion
///   negotiates no RTX here, str0m adds one even with no RTX payload type;
/// - the session names no stream (`a=msid-semantic:WMS *`);
/// - no `a=candidate` and no `a=end-of-candidates`: candidates travel as
///   `send_ice_candidates_zip`.
///
/// Only the posted text changes; str0m keeps its own offer for the answer.
#[must_use]
pub fn as_posted(sdp: &str) -> String {
    const DECLARES: [&str; 3] = ["a=ssrc:", "a=ssrc-group:", "a=msid:"];
    let mut out = String::with_capacity(sdp.len());
    let mut lines = sdp.split_inclusive("\r\n").peekable();
    let mut section: Vec<&str> = Vec::new();
    let flush = |section: &mut Vec<&str>, out: &mut String| {
        let media = section.first().is_some_and(|l| l.starts_with("m="));
        let receives = media && section.iter().any(|l| l.trim_end() == "a=recvonly");
        // The RTX SSRC is the second of a FID group.
        let rtx: Vec<String> = section
            .iter()
            .filter_map(|l| l.trim_end().strip_prefix("a=ssrc-group:FID "))
            .filter_map(|g| g.split_whitespace().nth(1).map(str::to_owned))
            .collect();
        for line in section.drain(..) {
            let bare = line.trim_end();
            if bare.starts_with("a=candidate:") || bare == "a=end-of-candidates" {
                continue;
            }
            if media && receives && DECLARES.iter().any(|d| line.starts_with(d)) {
                continue;
            }
            if media
                && (bare.starts_with("a=ssrc-group:FID ")
                    || rtx
                        .iter()
                        .any(|r| bare.starts_with(&format!("a=ssrc:{r} "))))
            {
                continue;
            }
            if !media && line.starts_with("o=") {
                let rest = line.split_once(' ').map_or("\r\n", |(_, rest)| rest);
                out.push_str("o=- ");
                out.push_str(rest);
            } else if !media && line.starts_with("a=msid-semantic:") {
                out.push_str("a=msid-semantic:WMS *\r\n");
            } else {
                out.push_str(line);
            }
        }
    };
    while let Some(line) = lines.next() {
        section.push(line);
        if lines.peek().is_none_or(|next| next.starts_with("m=")) {
            flush(&mut section, &mut out);
        }
    }
    out
}

/// Why `answer` must not be given to str0m, if it must not: it names one
/// payload type for two codecs. str0m keeps one table of payload types and
/// holds one claim per payload type with an `assert!`, not an error
/// (`format/payload_params.rs`, reached from `accept_answer`); pion refuses
/// such an answer with an error, and so does this. Only the number is
/// said: the text is the call's.
///
/// # Errors
/// [`Error::Peer`].
pub fn check_answer(sdp: &str) -> Result<(), Error> {
    let mut codec: [Option<&str>; 128] = [None; 128];
    for line in sdp.split('\n').map(str::trim) {
        let Some(map) = line.strip_prefix("a=rtpmap:") else {
            continue;
        };
        let (pt, encoding) = map.split_once(' ').unwrap_or((map, ""));
        let Some(slot) = pt.parse::<usize>().ok().filter(|&pt| pt < 128) else {
            continue;
        };
        let name = encoding.trim().split('/').next().unwrap_or("");
        match codec[slot] {
            Some(known) if !known.eq_ignore_ascii_case(name) => {
                return Err(Error::Peer {
                    step: "answer",
                    cause: format!("payload type {slot} names two codecs"),
                });
            }
            _ => codec[slot] = Some(name),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use olc_interop::{engine_vectors_dir, load_engine};
    use olc_rtc::peer::{IceMode, Peer, PeerConfig};
    use olc_rtc::DtlsVersion;
    use serde_json::Value;

    use super::*;
    use crate::signal::frames;
    use crate::testing::bounded;

    fn config() -> PeerConfig {
        PeerConfig {
            name: "dion-offer",
            crypto: olc_rtc::crypto(),
            dtls_version: DtlsVersion::Dtls12,
            host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            sctp_max_buffered: 128 * 1024,
            turn: Vec::new(),
            relay_only: false,
            ice_mode: IceMode::Udp,
        }
    }

    /// An offer made by a peer with the engine's settings.
    async fn made() -> (Peer, Offer) {
        olc_rtc::init();
        let (peer, _events) = Peer::start_tuned(&config(), tune).unwrap();
        let offer = peer.with_rtc(lay_out).unwrap();
        (peer, offer)
    }

    /// `"<kind> <direction>"` of every media section.
    fn kinds(sdp: &str) -> Vec<String> {
        sdp.split("\r\nm=")
            .skip(1)
            .map(|section| {
                let kind = section.split(' ').next().unwrap();
                let direction = ["sendrecv", "sendonly", "recvonly", "inactive"]
                    .into_iter()
                    .rfind(|d| section.contains(&format!("\r\na={d}")))
                    .unwrap_or("?");
                format!("{kind} {direction}")
            })
            .collect()
    }

    fn sections(sdp: &str) -> Vec<&str> {
        sdp.split("\r\nm=").skip(1).collect()
    }

    fn has(section: &str, line: &str) -> bool {
        section.lines().any(|l| l == line)
    }

    #[tokio::test]
    async fn offer_has_dion_layout() {
        bounded(async {
            let (peer, offer) = made().await;
            let sdp = &offer.sdp;
            let want: Vec<String> = LAYOUT
                .iter()
                .map(|l| {
                    format!(
                        "{} {}",
                        if l.video { "video" } else { "audio" },
                        if l.send { "sendonly" } else { "recvonly" }
                    )
                })
                .chain(["application sendrecv".to_owned()])
                .collect();
            let got = kinds(sdp);
            // The application line has no direction: the kind alone is
            // compared for it.
            assert_eq!(got.len(), 18, "{sdp}");
            assert_eq!(got[..17], want[..17], "{sdp}");
            assert!(got[17].starts_with("application "), "{sdp}");
            // Mids 0 to 16 in order, the data line after them.
            let mids = olc_rtc::sdp::section_mids(sdp);
            let names: Vec<String> = (0..18).map(|i| i.to_string()).collect();
            assert_eq!(mids, names, "{sdp}");
            assert_eq!(&*offer.camera, "12");
            assert_eq!(&*offer.screen, "13");
            // One bundle naming every mid.
            let bundle: Vec<&str> = sdp
                .lines()
                .filter(|l| l.starts_with("a=group:BUNDLE "))
                .collect();
            assert_eq!(
                bundle,
                [format!("a=group:BUNDLE {}", names.join(" "))],
                "{sdp}"
            );
            let all = sections(sdp);
            for (i, section) in all.iter().enumerate().take(17) {
                assert!(has(section, "a=rtcp-mux"), "section {i}");
                if LAYOUT[i].video {
                    assert!(
                        section
                            .lines()
                            .next()
                            .unwrap()
                            .ends_with(" UDP/TLS/RTP/SAVPF 96"),
                        "{section}"
                    );
                    for line in [
                        "a=rtpmap:96 VP8/90000",
                        "a=rtcp-fb:96 goog-remb",
                        "a=rtcp-fb:96 ccm fir",
                        "a=rtcp-fb:96 nack",
                        "a=rtcp-fb:96 nack pli",
                        "a=rtcp-fb:96 transport-cc",
                    ] {
                        assert!(has(section, line), "section {i}: no {line:?}");
                    }
                } else {
                    assert!(
                        section
                            .lines()
                            .next()
                            .unwrap()
                            .ends_with(" UDP/TLS/RTP/SAVPF 111"),
                        "{section}"
                    );
                    assert!(has(section, "a=rtpmap:111 opus/48000/2"), "{section}");
                    let fmtp = section
                        .lines()
                        .find(|l| l.starts_with("a=fmtp:111 "))
                        .unwrap();
                    assert!(fmtp.contains("minptime=10") && fmtp.contains("useinbandfec=1"));
                    assert!(has(section, "a=rtcp-fb:111 transport-cc"), "{section}");
                }
            }
            // No RTX, no other codec, no candidate.
            for word in [
                "rtx",
                "H264",
                "VP9",
                "a=candidate",
                "end-of-candidates",
                "str0m",
            ] {
                assert!(!sdp.contains(word), "{word:?} in\n{sdp}");
            }
            assert!(sdp.starts_with("v=0\r\no=- "), "{sdp}");
            assert!(sdp.contains("\r\na=msid-semantic:WMS *\r\n"), "{sdp}");
            assert!(sdp.ends_with("\r\n"), "{sdp}");
            // The camera line: the track video of the stream olcrtc, one
            // SSRC, no FID group.
            let camera = all[CAMERA_SEND_MID];
            assert!(has(camera, "a=msid:olcrtc video"), "{camera}");
            assert!(!camera.contains("ssrc-group"), "{camera}");
            let ssrcs: std::collections::BTreeSet<&str> = camera
                .lines()
                .filter_map(|l| l.strip_prefix("a=ssrc:"))
                .filter_map(|l| l.split(' ').next())
                .collect();
            assert_eq!(ssrcs.len(), 1, "{camera}");
            // A line that only receives declares nothing.
            for (i, section) in all.iter().enumerate().take(17) {
                if !LAYOUT[i].send {
                    assert!(
                        !section.contains("a=ssrc") && !section.contains("a=msid:"),
                        "{section}"
                    );
                }
            }
            assert_eq!(as_posted(sdp), *sdp, "posting twice changes the text");
            let shown = format!("{offer:?}");
            assert!(
                !shown.contains("ice-pwd") && !shown.contains("v=0"),
                "{shown}"
            );
            peer.close();
        })
        .await;
    }

    /// The kinds of random value, in the words of Go's vector.
    fn generic(line: &str) -> String {
        let kinds = [
            "session-id",
            "session-version",
            "fingerprint",
            "ice-ufrag",
            "ice-pwd",
            "ssrc",
            "id",
        ];
        // Go's placeholders: <kind-N>.
        let mut out = String::new();
        let mut rest = line;
        while let Some(at) = rest.find('<') {
            out.push_str(&rest[..at]);
            let tail = &rest[at..];
            let end = tail.find('>').map_or(tail.len(), |e| e + 1);
            let name = &tail[1..end.saturating_sub(1)];
            match name.rsplit_once('-') {
                Some((kind, n))
                    if kinds.contains(&kind) && n.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    out.push_str(&format!("<{kind}>"));
                }
                _ => out.push_str(&tail[..end]),
            }
            rest = &tail[end..];
        }
        out.push_str(rest);
        out
    }

    /// Ours, with the random values named as `generic` names them.
    fn named(line: &str) -> String {
        let after = |prefix: &str| line.strip_prefix(prefix);
        if let Some(rest) = after("o=- ") {
            let words: Vec<&str> = rest.split(' ').collect();
            return format!(
                "o=- <session-id> <session-version> {}",
                words[2..].join(" ")
            );
        }
        if after("a=fingerprint:").is_some() {
            let alg = line["a=fingerprint:".len()..].split(' ').next().unwrap();
            return format!("a=fingerprint:{alg} <fingerprint>");
        }
        if after("a=ice-ufrag:").is_some() {
            return "a=ice-ufrag:<ice-ufrag>".to_owned();
        }
        if after("a=ice-pwd:").is_some() {
            return "a=ice-pwd:<ice-pwd>".to_owned();
        }
        if let Some(rest) = after("a=ssrc:") {
            let (_, attr) = rest.split_once(' ').unwrap();
            let (name, value) = attr.split_once(':').unwrap();
            let value: Vec<&str> = value
                .split(' ')
                .map(|w| {
                    if w == "olcrtc" || w == "video" {
                        w
                    } else {
                        "<id>"
                    }
                })
                .collect();
            // The camera's cname is a fixed word in Go and str0m's own
            // here: both are an id.
            let value = if name == "cname" { vec!["<id>"] } else { value };
            return format!("a=ssrc:<ssrc> {name}:{}", value.join(" "));
        }
        if let Some(rest) = after("a=msid:") {
            let words: Vec<&str> = rest
                .split(' ')
                .map(|w| {
                    if w == "olcrtc" || w == "video" {
                        w
                    } else {
                        "<id>"
                    }
                })
                .collect();
            return format!("a=msid:{}", words.join(" "));
        }
        line.to_owned()
    }

    /// The Go offer's lines with the cname made an id as `named` does.
    fn go_lines(text: &str) -> Vec<String> {
        text.split("\r\n")
            .map(generic)
            .map(|l| {
                if l.contains(" cname:") {
                    l.split(" cname:").next().unwrap().to_owned() + " cname:<id>"
                } else {
                    l
                }
            })
            .collect()
    }

    /// A text split into its session part and its media sections, each a
    /// list of lines.
    fn split_sections(lines: Vec<String>) -> Vec<Vec<String>> {
        let mut out: Vec<Vec<String>> = vec![Vec::new()];
        for line in lines {
            if line.starts_with("m=") {
                out.push(Vec::new());
            }
            out.last_mut().unwrap().push(line);
        }
        out
    }

    /// What str0m's text says differently from pion's and the service
    /// took all the same (the Task 1 spike's offer had every one of these):
    /// each is checked on its own side, then left out of the comparison.
    ///
    /// - The fingerprint: pion writes it once for the session, str0m in
    ///   every media section.
    /// - `a=ice-options:trickle`: str0m only.
    /// - `a=rtcp-rsize`: pion only.
    /// - The audio lines' extmaps 1 to 3 (mid, rtp-stream-id,
    ///   repaired-rtp-stream-id): str0m only; pion offers audio the
    ///   transport-wide one alone.
    /// - `a=ssrc:` `label` and `mslabel` of a sending line: pion only.
    /// - The data section's `a=sendrecv` (pion) and `a=max-message-size`
    ///   (pion 1073741823, str0m 262144).
    fn known(lines: &[String], audio: bool, data: bool) -> Vec<String> {
        lines
            .iter()
            .filter(|l| {
                !(l.starts_with("a=fingerprint:")
                    || *l == "a=ice-options:trickle"
                    || *l == "a=rtcp-rsize"
                    || (audio
                        && ["a=extmap:1 ", "a=extmap:2 ", "a=extmap:3 "]
                            .iter()
                            .any(|p| l.starts_with(p)))
                    || (l.starts_with("a=ssrc:")
                        && (l.contains(" label:") || l.contains(" mslabel:")))
                    || (data && (*l == "a=sendrecv" || l.starts_with("a=max-message-size:"))))
            })
            .cloned()
            .collect()
    }

    #[tokio::test]
    async fn offer_matches_gos_line_for_line() {
        bounded(async {
            let (peer, offer) = made().await;
            let go_text = std::fs::read_to_string(engine_vectors_dir().join("dion/offer.sdp"))
                .expect("offer.sdp");
            let go = split_sections(go_lines(&go_text));
            let ours = split_sections(offer.sdp.split("\r\n").map(named).collect());
            assert_eq!(go.len(), ours.len(), "sections");
            // Where the differences sit.
            assert!(go[0]
                .iter()
                .any(|l| l.starts_with("a=fingerprint:sha-256 ")));
            assert!(!ours[0].iter().any(|l| l.starts_with("a=fingerprint:")));
            for (i, (go, ours)) in go.iter().zip(&ours).enumerate().skip(1) {
                assert!(
                    ours.iter().any(|l| l.starts_with("a=fingerprint:sha-256 ")),
                    "section {i}"
                );
                assert!(
                    ours.contains(&"a=ice-options:trickle".to_owned()),
                    "section {i}"
                );
                assert!(
                    go.contains(&"a=rtcp-rsize".to_owned()) || go[0].starts_with("m=application"),
                    "section {i}"
                );
            }
            let mut diffs = Vec::new();
            for (i, (go, ours)) in go.iter().zip(&ours).enumerate() {
                let audio = go.first().is_some_and(|l| l.starts_with("m=audio"));
                let data = go.first().is_some_and(|l| l.starts_with("m=application"));
                // The order of the attribute lines inside a section is each
                // library's own: the lines are compared as a set, sorted.
                let (mut a, mut b) = (known(go, audio, data), known(ours, audio, data));
                a.sort();
                b.sort();
                if a != b {
                    let only_go: Vec<&String> = a.iter().filter(|l| !b.contains(l)).collect();
                    let only_ours: Vec<&String> = b.iter().filter(|l| !a.contains(l)).collect();
                    diffs.push(format!(
                        "section {i} ({}): only in Go {only_go:?}; only ours {only_ours:?}",
                        go.first().cloned().unwrap_or_default()
                    ));
                }
            }
            assert!(
                diffs.is_empty(),
                "{}\nours:\n{}",
                diffs.join("\n"),
                offer.sdp
            );
            peer.close();
        })
        .await;
    }

    #[test]
    fn descriptors_are_gos() {
        let file = load_engine("dion/offer.json");
        let params = &file["frame_params"];
        let go = params["transceivers"].as_array().unwrap();
        let ours = descriptors("");
        assert_eq!(go.len(), 17);
        for (go, ours) in go.iter().zip(&ours) {
            assert_eq!(*go, serde_json::to_value(ours).unwrap());
        }
        let channels = serde_json::to_value(channels()).unwrap();
        assert_eq!(params["datachannels"], channels);
        // A session id, when one is given, fills the field.
        assert!(descriptors("s-0001")
            .iter()
            .all(|d| d.session_id == "s-0001"));
        // The constants are the layout's.
        assert_eq!(LAYOUT[CAMERA_SEND_MID], line(true, true, "Video"));
        assert_eq!(LAYOUT[SCREEN_SEND_MID], line(true, true, "ScreenSharing"));
        assert_eq!(LAYOUT[SCREEN_RECV_MID], line(true, false, "ScreenSharing"));
        assert_eq!(LAYOUT[AUDIO_RECV_MID], line(false, false, "Audio"));
        let mut slots = SLOT_MIDS;
        slots.sort_unstable();
        assert_eq!(slots, [0, 1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[tokio::test]
    async fn the_sdp_offer_frame_is_gos() {
        bounded(async {
            let (peer, offer) = made().await;
            let file = load_engine("dion/offer.json");
            let go = &file["frame_params"];
            let text = frames::sdp_offer(&offer.sdp, &descriptors(""), &channels());
            let frame: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(frame["method"], "client:request:media:sdp_offer");
            let mut params = frame["params"].clone();
            // The offer's envelope, decoded: its text is ours to choose.
            let envelope = crate::signal::zip::decode(params["offer"].as_str().unwrap()).unwrap();
            let envelope: Value = serde_json::from_slice(&envelope).unwrap();
            assert_eq!(envelope["type"], "offer");
            assert_eq!(envelope["sdp"], offer.sdp);
            assert_eq!(envelope.as_object().unwrap().len(), 2);
            params["offer"] = serde_json::json!({"type": "offer", "sdp": "<offer.sdp>"});
            assert_eq!(&params, go);
            for (key, want) in [
                ("mic_state", Value::Bool(false)),
                ("cam_state", Value::Bool(false)),
                ("noise_suppression_state", Value::Bool(true)),
                ("video_quality", Value::Null),
                ("screen_sharing_quality", Value::from("default")),
            ] {
                assert_eq!(params[key], want, "{key}");
            }
            assert_eq!(params["datachannels"].as_array().unwrap().len(), 5);
            assert_eq!(params["transceivers"].as_array().unwrap().len(), 17);
            peer.close();
        })
        .await;
    }

    #[test]
    fn a_payload_clash_is_refused() {
        let clash = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 VP8/90000\r\n\
                     m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 H264/90000\r\n";
        let err = check_answer(clash).unwrap_err();
        assert_eq!(
            err.to_string(),
            "dion: answer: payload type 96 names two codecs"
        );
        // The same codec twice, in any case, is one claim.
        let same =
            "a=rtpmap:96 VP8/90000\r\na=rtpmap:96 vp8/90000\r\na=rtpmap:111 opus/48000/2\r\n";
        assert_eq!(check_answer(same), Ok(()));
        assert_eq!(check_answer(""), Ok(()));
    }

    #[test]
    fn a_drifted_layout_is_refused() {
        // str0m numbers the lines from 0 in order; what it would have to do
        // to drift cannot be made from outside, so the check is held to the
        // lists it would be given.
        let names: Vec<String> = (0..17).map(|i| i.to_string()).collect();
        let ok = |list: &[String]| in_order(list.iter().map(String::as_str));
        assert_eq!(ok(&names), Ok(()));
        let mut skipped = names.clone();
        skipped[16] = "17".to_owned();
        let mut swapped = names.clone();
        swapped.swap(3, 4);
        for bad in [skipped, swapped, names[1..].to_vec(), names[..16].to_vec()] {
            let err = ok(&bad).unwrap_err();
            assert_eq!(err, Error::LayoutDrift);
            assert_eq!(err.to_string(), "dion: offer layout drifted");
        }
    }

    #[test]
    fn what_is_posted_is_what_go_posts_of_a_made_up_offer() {
        // The rules of as_posted on a text of str0m's shape.
        let text = "v=0\r\no=str0m 1 2 IN IP4 0.0.0.0\r\na=msid-semantic: WMS a b\r\n\
            m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:0\r\na=ssrc-group:FID 10 11\r\na=ssrc:10 cname:x\r\n\
            a=ssrc:11 cname:x\r\na=msid:s t\r\na=candidate:1 1 udp 1 192.0.2.1 5 typ host\r\na=end-of-candidates\r\na=sendonly\r\n\
            m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\na=ssrc:12 cname:y\r\na=msid:u v\r\na=recvonly\r\n";
        let posted = as_posted(text);
        assert_eq!(
            posted,
            "v=0\r\no=- 1 2 IN IP4 0.0.0.0\r\na=msid-semantic:WMS *\r\n\
             m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:0\r\na=ssrc:10 cname:x\r\na=msid:s t\r\na=sendonly\r\n\
             m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\na=recvonly\r\n"
        );
    }
}
