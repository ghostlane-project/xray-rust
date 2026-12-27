// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Frames whose headers no key covers: a vp8channel header and a KCP header
//! are plain, so what a frame may change rests on who the handshake bound,
//! and on bounds that hold for any input.

use std::time::{Duration, Instant};

use olc_kcp::link;
use olc_kcp::message;
use olc_kcp::session::{Config as KcpConfig, Session};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use olc_vp8channel::wire::{
    append_batch_packet, epoch_header, CONTROL_EPOCH_FLAG, MAX_DATAGRAMS_PER_FRAME,
    MAX_INBOUND_FRAME, MAX_PAYLOAD_SIZE,
};
use olc_vp8channel::{Carrier, Channel, Config, Inbound, Options};

const LOCAL: u32 = 0x0000_1111;
const PEER: u32 = 0x0000_2222;
const OTHER: u32 = 0x0000_3333;

// Room for twice the transport's message cap (61,440) and no more than a
// megabyte; a frame, twice the transport's sample.
const _: () = assert!(olc_vp8channel::conn::MAX_INBOUND_MESSAGE >= 2 * 61_440);
const _: () = assert!(olc_vp8channel::conn::MAX_INBOUND_MESSAGE < 1 << 20);
const _: () = assert!(MAX_INBOUND_FRAME >= 2 * MAX_PAYLOAD_SIZE);

fn config() -> Config {
    Config {
        channel_id: "headers".into(),
        room_url: String::new(),
        options: Options::with_defaults(30, 1),
        constrained: false,
        carrier: Carrier::Vp8,
    }
}

/// A frame: the header of (`src`, `dst`) and each KCP packet, sealed as the
/// link seals it (a single packet needs no batch).
fn frame(token: u32, src: u32, dst: u32, packet: &[u8]) -> Vec<u8> {
    let mut f = epoch_header(token, src, dst).to_vec();
    link::wrap_into(&mut f, &[], packet);
    f
}

fn drain(s: &mut Session) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while let Some(p) = s.peek_output() {
        v.push(p.to_vec());
        s.pop_output();
    }
    v
}

fn confirmed() -> (Channel, Instant) {
    let t0 = Instant::now();
    let mut ch = Channel::with_epoch(&config(), t0, LOCAL);
    ch.connect(t0);
    ch.confirm_peer("00002222", t0).unwrap();
    (ch, t0)
}

#[test]
fn once_a_peer_is_confirmed_its_control_plane_is_the_only_one_taken() {
    let t0 = Instant::now();
    let mut ch = Channel::with_epoch(&config(), t0, LOCAL);
    ch.connect(t0);
    let (token, control) = (ch.token(), ch.control_epoch());
    let mut peer = Session::new(KcpConfig::vp8channel_constrained(), t0);
    message::send(&mut peer, b"hello", t0).unwrap();
    let packet = drain(&mut peer).remove(0);
    // Before the handshake the control plane takes any source.
    let first = ch.handle_incoming_frame(
        &frame(token, OTHER | CONTROL_EPOCH_FLAG, control, &packet),
        t0,
    );
    assert!(matches!(first, Inbound::Control), "{first:?}");
    let (mut ch, t0) = confirmed();
    let from_other = frame(token, OTHER | CONTROL_EPOCH_FLAG, control, &packet);
    let got = ch.handle_incoming_frame(&from_other, t0);
    assert!(!matches!(got, Inbound::Control), "taken: {got:?}");
    assert!(ch.read_control().is_none(), "nothing reached the plane");
    let real = frame(token, PEER | CONTROL_EPOCH_FLAG, control, &packet);
    let got = ch.handle_incoming_frame(&real, t0);
    assert!(matches!(got, Inbound::Control), "{got:?}");
    assert_eq!(ch.read_control().as_deref(), Some(&b"hello"[..]));
}

/// A server whose call was rebuilt goes on under a new epoch, and there it
/// says goodbye to the sessions it had. Refused as another's, that word left
/// the client waiting out its whole liveness window. What lets it in is the
/// silence of the peer that was bound.
#[test]
fn a_bound_peer_gone_silent_is_heard_under_its_next_epoch() {
    let (mut ch, t0) = confirmed();
    let (token, control) = (ch.token(), ch.control_epoch());
    let at = |ms| t0 + Duration::from_millis(ms);
    let mut peer = Session::new(KcpConfig::vp8channel_constrained(), t0);
    message::send(&mut peer, b"goodbye", t0).unwrap();
    let packet = drain(&mut peer).remove(0);
    let next = frame(token, OTHER | CONTROL_EPOCH_FLAG, control, &packet);
    let sign = epoch_header(token, PEER, 0).to_vec();
    // The peer is heard, if only by the sign of life it gives when idle.
    for ms in [100, 900, 1800] {
        assert!(matches!(
            ch.handle_incoming_frame(&sign, at(ms)),
            Inbound::DataKeepalive
        ));
        let got = ch.handle_incoming_frame(&next, at(ms + 899));
        assert!(matches!(got, Inbound::ControlOtherPeer), "{got:?}");
    }
    assert!(ch.read_control().is_none());
    // And then it is not.
    let got = ch.handle_incoming_frame(&next, at(2801));
    assert!(matches!(got, Inbound::Control), "{got:?}");
    assert_eq!(ch.read_control().as_deref(), Some(&b"goodbye"[..]));
}

/// The data plane's messages are records of at most 32,820 bytes (the
/// transport's cap is 61,440): one of that size comes through, the bound is
/// at least twice the cap, and a prefix that asks for megabytes ends the plane
/// and asks for a rejoin.
#[test]
fn the_length_prefix_is_bounded_and_an_oversize_one_asks_for_a_rejoin() {
    let (mut ch, t0) = confirmed();
    let token = ch.token();
    let mut peer = Session::new(KcpConfig::vp8channel_constrained(), t0);
    // The largest record a data plane carries: 32,776 bytes of smux frame and
    // the record's 44.
    let big = vec![9u8; 32_820];
    message::send(&mut peer, &big, t0).unwrap();
    let mut verdicts = Vec::new();
    for step in 0..10 {
        let at = t0 + Duration::from_millis(step * 20);
        peer.update(at);
        for p in drain(&mut peer) {
            let v = ch.handle_incoming_frame(&frame(token, PEER, LOCAL, &p), at);
            verdicts.push(format!("{v:?}"));
        }
    }
    let got = ch.read_data();
    assert_eq!(
        got.as_ref().map(Vec::len),
        Some(big.len()),
        "{} frames: {:?}",
        verdicts.len(),
        verdicts.iter().take(3).collect::<Vec<_>>()
    );
    assert_eq!(got.as_deref(), Some(&big[..]));
    assert!(ch.take_reconnect().is_none());

    let (mut ch, t0) = confirmed();
    let mut peer = Session::new(KcpConfig::vp8channel_constrained(), t0);
    peer.write(&[&(1u32 << 20).to_be_bytes()], t0).unwrap();
    for p in drain(&mut peer) {
        ch.handle_incoming_frame(&frame(token, PEER, LOCAL, &p), t0);
    }
    assert!(ch.read_data().is_none());
    assert_eq!(
        ch.take_reconnect(),
        Some("oversize message on the data plane")
    );
    assert!(ch.read_data().is_none(), "and it stays ended");
    assert!(ch.take_reconnect().is_none(), "asked once");
}

/// No frame a peer sends is longer than the transport's sample, so a longer
/// one is dropped unread: not parsed, not counted as the peer's.
#[test]
fn a_frame_longer_than_any_sample_is_dropped_unread() {
    let t0 = Instant::now();
    let mut ch = Channel::with_epoch(&config(), t0, LOCAL);
    ch.connect(t0);
    let mut f = epoch_header(ch.token(), OTHER, LOCAL).to_vec();
    f.resize(MAX_INBOUND_FRAME + 1, 0);
    assert!(matches!(
        ch.handle_incoming_frame(&f, t0),
        Inbound::Oversize
    ));
    assert!(!ch.peer_seen(), "a frame that was never read says nothing");
    f.truncate(MAX_INBOUND_FRAME);
    assert!(!matches!(
        ch.handle_incoming_frame(&f, t0),
        Inbound::Oversize
    ));
}

/// A batch holds as many datagrams as the writer packs (64 by default): a
/// frame of more hands up the first of them, and the scan is all the rest costs.
#[test]
fn a_datagram_batch_is_capped() {
    let (mut ch, t0) = confirmed();
    let token = ch.token();
    let got = Arc::new(AtomicUsize::new(0));
    let sink = Arc::clone(&got);
    ch.set_datagram_sink(Some(Box::new(move |_| {
        sink.fetch_add(1, Ordering::Relaxed);
    })));
    let batch = |entries: usize| {
        let mut f = epoch_header(token, PEER, LOCAL).to_vec();
        f.extend_from_slice(b"OLUB");
        for _ in 0..entries {
            append_batch_packet(&mut f, b"OLUD0123456789");
        }
        f
    };
    ch.handle_incoming_frame(&batch(64), t0);
    assert_eq!(got.load(Ordering::Relaxed), 64, "a writer's own batch");
    got.store(0, Ordering::Relaxed);
    let many = batch(3000);
    assert!(many.len() <= MAX_INBOUND_FRAME);
    ch.handle_incoming_frame(&many, t0);
    assert_eq!(got.load(Ordering::Relaxed), MAX_DATAGRAMS_PER_FRAME);
}
