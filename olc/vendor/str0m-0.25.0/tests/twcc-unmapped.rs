//! XRAY-PATCH: an authenticated RTP packet that reaches no stream still has its transport-wide
//! number reported received, as pion's feedback reports every packet that carries one: an
//! SFU's pacer probes a consumer's downlink with padding on SSRCs of its own, and its estimator
//! counts every number the feedback leaves out as lost. And the feedback names the last
//! packet's SSRC, as libwebrtc and pion do.
//!
//! Negotiate and connect real peers, then inject encrypted packets through `Rtc::handle_input`.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use str0m::_internal_test_exports::TestSrtp;
use str0m::crypto::dtls::{KeyingMaterial, SrtpProfile};
use str0m::media::{Direction, MediaKind};
use str0m::net::{Protocol, Receive};
use str0m::rtp::rtcp::Rtcp;
use str0m::rtp::{ExtensionValues, RawPacket, RtpHeader};
use str0m::{Event, Input, Output};

mod common;
use common::{Peer, TestRtc, init_crypto_default, init_log, progress};

/// An SSRC the SDP does not name.
const UNANNOUNCED: u32 = 0x5a5a_5a5a;
const L_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1000);
const R_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), 2000);
const FEEDBACK_WAIT: Duration = Duration::from_millis(50);

#[test]
fn an_unannounced_ssrcs_numbers_are_reported_received() {
    for rtp_mode in [false, true] {
        let (mut receiver, mut srtp, _) = receiver(rtp_mode);
        // Padding, as a pacer probes: across the RTP rollover, two of them reordered, each
        // sent twice.
        let receipts = [
            (65534, 40),
            (65535, 41),
            (65537, 43),
            (65536, 42),
            (65540, 44),
        ];
        for (seq, twcc) in receipts {
            let header = header(UNANNOUNCED, 97, true, seq as u16, twcc);
            let packet = srtp.protect(header, seq, &[0, 0, 0, 4], receiver._exts());
            inject(&mut receiver, &packet);
            inject(&mut receiver, &packet);
        }
        // Media on it too.
        let header = header(UNANNOUNCED, 96, false, 7, 45);
        let packet = srtp.protect(header, 65543, &[0x10, 1, 2, 3], receiver._exts());
        inject(&mut receiver, &packet);

        advance(&mut receiver, FEEDBACK_WAIT);
        let expected = [
            (40, true),
            (41, true),
            (42, true),
            (43, true),
            (44, true),
            (45, true),
        ];
        assert_eq!(feedback(&receiver), expected);
        assert_eq!(raw_receipts(&receiver), 6, "replays must be left out");
        assert_no_media(&receiver);
    }
}

#[test]
fn a_known_ssrcs_packet_at_a_payload_type_without_parameters_is_reported_received() {
    let (mut receiver, mut srtp, main) = receiver(true);
    let header = header(main, 127, false, 100, 40);
    let packet = srtp.protect(header, 100, &[0x10, 1, 2, 3], receiver._exts());
    inject(&mut receiver, &packet);
    advance(&mut receiver, FEEDBACK_WAIT);
    assert_eq!(feedback(&receiver), [(40, true)]);
    assert_no_media(&receiver);
}

#[test]
fn a_forged_packet_is_not_reported_and_keeps_the_rollover() {
    let (mut receiver, mut srtp, _) = receiver(true);
    let mut forged = srtp.protect(
        header(UNANNOUNCED, 97, true, 65530, 39),
        65530,
        &[0, 0, 0, 4],
        receiver._exts(),
    );
    *forged.last_mut().unwrap() ^= 1;
    inject(&mut receiver, &forged);
    advance(&mut receiver, FEEDBACK_WAIT);
    assert!(feedback(&receiver).is_empty());
    assert_eq!(raw_receipts(&receiver), 0);

    // The forged high sequence number must not move the rollover counter these decrypt with.
    for twcc in 40..=41 {
        let header = header(UNANNOUNCED, 97, true, twcc, twcc);
        let packet = srtp.protect(header, twcc as u64, &[0, 0, 0, 4], receiver._exts());
        inject(&mut receiver, &packet);
    }
    advance(&mut receiver, FEEDBACK_WAIT);
    let received: Vec<_> = feedback(&receiver)
        .into_iter()
        .filter(|(_, received)| *received)
        .collect();
    assert_eq!(received, [(40, true), (41, true)]);
    assert_eq!(raw_receipts(&receiver), 2);
}

/// XRAY-PATCH: the feedback's media SSRC is the last registered packet's, as libwebrtc and
/// pion name it, not whichever receive stream comes first.
#[test]
fn the_feedback_names_the_last_packets_ssrc() {
    let (mut receiver, mut srtp, main) = receiver(true);
    let packet = srtp.protect(
        header(main, 96, false, 100, 40),
        100,
        &[0x10, 1, 2, 3],
        receiver._exts(),
    );
    inject(&mut receiver, &packet);
    advance(&mut receiver, FEEDBACK_WAIT);
    assert_eq!(last_feedback_ssrc(&receiver), Some(main));

    let header = header(UNANNOUNCED, 97, true, 7, 41);
    let packet = srtp.protect(header, 7, &[0, 0, 0, 4], receiver._exts());
    inject(&mut receiver, &packet);
    advance(&mut receiver, FEEDBACK_WAIT);
    assert_eq!(last_feedback_ssrc(&receiver), Some(UNANNOUNCED));
}

fn last_feedback_ssrc(receiver: &TestRtc) -> Option<u32> {
    receiver
        .events
        .iter()
        .rev()
        .find_map(|(_, event)| match event.as_raw_packet() {
            Some(RawPacket::RtcpTx(Rtcp::Twcc(twcc))) => Some(*twcc.ssrc),
            _ => None,
        })
}

/// A connected receiver of one VP8 stream the offer names by SSRC, its SRTP keys replaced by
/// known ones, and that stream's SSRC.
fn receiver(rtp_mode: bool) -> (TestRtc, TestSrtp, u32) {
    init_log();
    init_crypto_default();
    let configure = |config: str0m::RtcConfig| {
        config
            .clear_codecs()
            .enable_vp8(true)
            .set_rtp_mode(rtp_mode)
            .set_reordering_size_video(0)
            .enable_raw_packets(true)
    };
    let mut sender = TestRtc::new_with_config(Peer::Left, configure);
    let mut receiver = TestRtc::new_with_config(Peer::Right, configure);
    sender.add_host_candidate(L_ADDR);
    receiver.add_host_candidate(R_ADDR);
    let mut change = sender.sdp_api();
    change.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
    let (offer, pending) = change.apply().unwrap();
    let sdp = offer.to_sdp_string();
    let main: u32 = sdp
        .lines()
        .find_map(|l| l.strip_prefix("a=ssrc:"))
        .and_then(|l| l.split(' ').next())
        .and_then(|n| n.parse().ok())
        .expect("the offer names its SSRC");
    let answer = receiver.sdp_api().accept_offer(offer).unwrap();
    sender.sdp_api().accept_answer(pending, answer).unwrap();
    while !sender.is_connected() || !receiver.is_connected() {
        let timed_out = sender.duration() >= Duration::from_secs(10);
        assert!(!timed_out, "failed to connect");
        progress(&mut sender, &mut receiver).unwrap();
    }

    let profile = SrtpProfile::AEAD_AES_128_GCM;
    let crypto = str0m::crypto::from_feature_flags();
    let material = KeyingMaterial::new(&[42; 56]);
    let srtp = TestSrtp::new(&crypto, profile, &material);
    receiver._set_srtp_keys(material, profile, false);
    drain(&mut receiver);
    receiver.events.clear();
    (receiver, srtp, main)
}

/// No mid and no rid: nothing the receiver could discover a stream by.
fn header(ssrc: u32, pt: u8, padding: bool, seq: u16, twcc: u16) -> RtpHeader {
    RtpHeader {
        has_extension: true,
        has_padding: padding,
        marker: true,
        ssrc: ssrc.into(),
        payload_type: pt.into(),
        sequence_number: seq,
        timestamp: 3000,
        ext_vals: ExtensionValues {
            transport_cc: Some(twcc),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn inject(receiver: &mut TestRtc, packet: &[u8]) {
    let receive = Receive {
        proto: Protocol::Udp,
        source: L_ADDR,
        destination: R_ADDR,
        contents: packet.try_into().unwrap(),
    };
    let input = Input::Receive(receiver.last, receive);
    receiver.handle_input(input).unwrap();
}

/// Follow the timeouts requested by `Rtc` so missing feedback scheduling fails the test.
fn advance(receiver: &mut TestRtc, duration: Duration) {
    let end = receiver.last + duration;
    loop {
        let next = drain(receiver);
        if next > end {
            break;
        }
        receiver.last = next.max(receiver.last);
        let input = Input::Timeout(receiver.last);
        receiver.handle_input(input).unwrap();
    }
}

fn drain(receiver: &mut TestRtc) -> Instant {
    loop {
        match receiver.poll_output().unwrap() {
            Output::Event(event) => receiver.events.push((receiver.last, event)),
            Output::Transmit(_) => {}
            Output::Timeout(next) => return next,
        }
    }
}

fn feedback(receiver: &TestRtc) -> Vec<(u64, bool)> {
    let mut received = Vec::new();
    for (_, event) in &receiver.events {
        if let Some(RawPacket::RtcpTx(Rtcp::Twcc(twcc))) = event.as_raw_packet() {
            let receipts = twcc.clone().into_iter(receiver.start, 0.into());
            received.extend(receipts.map(|(seq, _, received)| (*seq, received.is_some())));
        }
    }
    received.sort_unstable();
    received.dedup();
    received
}

fn raw_receipts(receiver: &TestRtc) -> usize {
    receiver
        .events
        .iter()
        .filter(|(_, event)| matches!(event.as_raw_packet(), Some(RawPacket::RtpRx(_, _))))
        .count()
}

fn assert_no_media(receiver: &TestRtc) {
    for (_, event) in &receiver.events {
        if let Event::RtpPacket(_) | Event::MediaData(_) = event {
            panic!("a packet that reaches no stream was handed up as media: {event:?}");
        }
    }
}
