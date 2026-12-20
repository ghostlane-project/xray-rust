// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Frames whose headers say whatever the sender likes: no key covers a
//! vp8channel header or a KCP header, so what a frame may change rests on
//! who the handshake bound, and on bounds that hold for any input.

use std::time::{Duration, Instant};

use olc_kcp::link;
use olc_kcp::message;
use olc_kcp::session::{Config as KcpConfig, Session};
use olc_vp8channel::wire::{epoch_header, CONTROL_EPOCH_FLAG};
use olc_vp8channel::{Carrier, Channel, Config, Inbound, Options};

const LOCAL: u32 = 0x0000_1111;
const PEER: u32 = 0x0000_2222;
const STRANGER: u32 = 0x0000_3333;

fn config() -> Config {
    Config {
        channel_id: "forged".into(),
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
    let first = ch.handle_incoming_frame(&frame(token, STRANGER | CONTROL_EPOCH_FLAG, control, &packet), t0);
    assert!(matches!(first, Inbound::Control), "{first:?}");
    let (mut ch, t0) = confirmed();
    let forged = frame(token, STRANGER | CONTROL_EPOCH_FLAG, control, &packet);
    let got = ch.handle_incoming_frame(&forged, t0);
    assert!(!matches!(got, Inbound::Control), "taken: {got:?}");
    assert!(ch.read_control().is_none(), "nothing reached the plane");
    let real = frame(token, PEER | CONTROL_EPOCH_FLAG, control, &packet);
    let got = ch.handle_incoming_frame(&real, t0);
    assert!(matches!(got, Inbound::Control), "{got:?}");
    assert_eq!(ch.read_control().as_deref(), Some(&b"hello"[..]));
}

/// The data plane's messages are records of at most 32,820 bytes (the
/// transport's cap is 61,440): one of that size comes through, the bound is
/// at least twice the cap, and a prefix that asks for megabytes ends the plane
/// and asks for a rejoin.
#[test]
fn the_length_prefix_is_bounded_and_an_oversize_one_asks_for_a_rejoin() {
    assert!(olc_vp8channel::conn::MAX_INBOUND_MESSAGE >= 2 * 61_440);
    assert!(olc_vp8channel::conn::MAX_INBOUND_MESSAGE < 1 << 20);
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
