// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The golden vectors of Go at the pin
//! (`olc/interop/vectors/2d4266af/jitsi/`, made by the overlay's
//! `zz_vectors_test.go` in `internal/auth/jitsi` and `internal/engine/jitsi`):
//! what this crate reads, tidies, frames and accepts is what Go's code does
//! with the same input.

use std::time::Instant;

use olc_interop::{load, unhex};
use serde_json::Value;

use crate::configjs::{
    library_domain, media_type, should_retry_with_fallback, whole_lines, StatusError,
    FALLBACK_CONFIG,
};
use crate::epoch::{Epochs, PeerIdError};
use crate::frame::{
    decode_raw, encode_frame, endpoint_message, FrameError, Message, WindowFrame, WindowKind, MAGIC,
};
use crate::nick::{normalise_host, sanitise_nick, xmpp_domain};
use crate::room::{parse_room_url, RoomError};

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn list(v: &Value) -> &[Value] {
    v.as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| panic!("not a list: {v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

fn hex_of(b: &[u8]) -> String {
    olc_interop::hex(b)
}

#[test]
fn a_room_link_is_read_as_go_reads_it() {
    let cases = load("jitsi/room.json");
    assert!(list(&cases).len() >= 30, "{} cases", list(&cases).len());
    for c in list(&cases) {
        let raw = s(&c["raw"]);
        let got = parse_room_url(raw);
        let want = match s(&c["error"]) {
            "" => Ok((s(&c["host"]).to_owned(), s(&c["room"]).to_owned())),
            "required" => Err(RoomError::Required),
            "invalid" => Err(RoomError::Invalid),
            other => panic!("{other}"),
        };
        assert_eq!(got, want, "{raw:?}");
    }
}

#[test]
fn nicks_hosts_and_domains_are_tidied_as_go_tidies_them() {
    let c = load("jitsi/nick.json");
    let nicks = list(&c["sanitise_nick"]);
    assert!(nicks.len() >= 25, "{}", nicks.len());
    for r in nicks {
        assert_eq!(sanitise_nick(s(&r["raw"])), s(&r["want"]), "{:?}", r["raw"]);
    }
    for r in list(&c["normalise_host"]) {
        assert_eq!(
            normalise_host(s(&r["raw"])),
            s(&r["want"]),
            "{:?}",
            r["raw"]
        );
    }
    let domains = list(&c["xmpp_domain"]);
    assert!(domains.len() >= 10);
    for r in domains {
        assert_eq!(
            xmpp_domain(s(&r["jid"]), s(&r["fallback"])),
            s(&r["want"]),
            "{:?}",
            r["jid"]
        );
    }
}

#[test]
fn config_js_is_judged_as_go_judges_it() {
    let c = load("jitsi/configjs.json");
    let rows = list(&c["library_domain"]);
    assert!(rows.len() >= 25, "{}", rows.len());
    for r in rows {
        assert_eq!(
            library_domain(s(&r["body"]).as_bytes()),
            s(&r["want"]),
            "{}",
            s(&r["name"])
        );
    }
    for r in list(&c["whole_lines"]) {
        assert_eq!(
            whole_lines(s(&r["body"]).as_bytes()),
            s(&r["want"]).as_bytes(),
            "{:?}",
            r["body"]
        );
    }
    for r in list(&c["status"]) {
        let e = StatusError {
            code: u16::try_from(n(&r["code"])).unwrap(),
            media_type: s(&r["media_type"]).to_owned(),
        };
        assert_eq!(e.is_final(), r["final"] == true, "{}", e.code);
        assert_eq!(e.to_string(), s(&r["text"]));
    }
    for r in list(&c["media_type"]) {
        let header = (r["set"] == true).then(|| s(&r["header"]));
        assert_eq!(media_type(header), s(&r["want"]), "{:?}", r["header"]);
    }
    for r in list(&c["retry"]) {
        let err = (r["has_err"] == true).then(|| s(&r["err"]));
        assert_eq!(
            should_retry_with_fallback(err, r["failed"] == true),
            r["want"] == true,
            "{err:?}"
        );
    }
    assert_eq!(s(&c["fallback_config"]), FALLBACK_CONFIG);
}

#[test]
fn bridge_frames_and_json_are_go_s() {
    let c = load("jitsi/frames.json");
    let encodes = list(&c["encode"]);
    assert!(encodes.len() >= 7);
    for r in encodes {
        let data = match r["zeros"].as_u64() {
            Some(z) => vec![0u8; usize::try_from(z).unwrap()],
            None => unhex(s(&r["data_hex"])),
        };
        let got = encode_frame(&data, n(&r["local"]) as u32, n(&r["peer"]) as u32);
        if r["too_big"] == true {
            assert_eq!(got, Err(FrameError::SendTooLarge), "{} bytes", data.len());
            continue;
        }
        let got = got.unwrap();
        match r["frame_len"].as_u64() {
            Some(len) => {
                assert_eq!(got.len() as u64, len);
                assert_eq!(hex_of(&got[..12]), s(&r["frame_head_hex"]));
                assert!(got[12..].iter().all(|b| *b == 0));
            }
            None => assert_eq!(hex_of(&got), s(&r["frame_hex"])),
        }
    }

    let decodes = list(&c["decode_raw"]);
    assert!(decodes.len() >= 20);
    for r in decodes {
        let mut fields: Value = serde_json::from_str(s(&r["fields"])).unwrap();
        fields["colibriClass"] = r["class"].clone();
        let m = Message::parse(&fields.to_string()).unwrap();
        let got = decode_raw(&m);
        let want = (r["some"] == true).then(|| unhex(s(&r["want_hex"])));
        assert_eq!(got, want, "{}", s(&r["name"]));
    }

    for r in list(&c["endpoint_message"]) {
        let data = unhex(s(&r["data_hex"]));
        assert_eq!(
            endpoint_message(s(&r["to"]), &data),
            s(&r["json"]),
            "{:?}",
            r["to"]
        );
    }

    for r in list(&c["window"]) {
        let bytes = unhex(s(&r["hex"]));
        let got = WindowFrame::parse(&bytes);
        if r["parsed"] != true {
            assert_eq!(got, None, "{}", s(&r["hex"]));
            continue;
        }
        let f = got.unwrap_or_else(|| panic!("{} was not parsed", s(&r["hex"])));
        let kind = match n(&r["kind"]) {
            1 => WindowKind::Mark,
            2 => WindowKind::Echo,
            k => WindowKind::Other(u8::try_from(k).unwrap()),
        };
        assert_eq!(
            (
                f.kind,
                u64::from(f.sender_epoch),
                u64::from(f.receiver_epoch),
                f.counter
            ),
            (kind, n(&r["sender"]), n(&r["receiver"]), n(&r["counter"]))
        );
        assert_eq!(hex_of(&f.encode()), s(&r["hex"]), "it writes what it read");
    }
}

#[test]
fn the_epoch_rules_are_go_s() {
    let runs = load("jitsi/epoch.json");
    assert!(list(&runs).len() >= 6);
    for run in list(&runs) {
        let mut e = Epochs::new(n(&run["local"]) as u32, run["targeted"] == true);
        for (i, st) in list(&run["steps"]).iter().enumerate() {
            let name = format!("{} step {i}", s(&run["name"]));
            let mut delivered: Option<Vec<u8>> = None;
            let mut error = "";
            match s(&st["op"]) {
                "recv" => {
                    let raw = unhex(st["raw_hex"].as_str().unwrap_or(""));
                    let got = e.receive(st["from"].as_str().unwrap_or(""), &raw, Instant::now());
                    // Go hands data up when there is any: an announce has none.
                    delivered = got.body.filter(|b| !b.is_empty());
                    assert!(MAGIC.len() == 4);
                }
                "confirm" => {
                    error = match e.confirm_peer(st["peer_id"].as_str().unwrap_or("")) {
                        Ok(_) => "",
                        Err(PeerIdError::Parse) => "parse",
                        Err(PeerIdError::Invalid) => "invalid",
                    };
                }
                "reset" => e.reset_peer(),
                other => panic!("{other}"),
            }
            assert_eq!(
                delivered.is_some(),
                st["delivered"] == true,
                "{name}: delivered"
            );
            if let Some(d) = delivered {
                assert_eq!(hex_of(&d), s(&st["delivered_hex"]), "{name}");
            }
            assert_eq!(error, st["error"].as_str().unwrap_or(""), "{name}: error");
            assert_eq!(
                u64::from(e.peer_epoch()),
                n(&st["peer_epoch"]),
                "{name}: peer epoch"
            );
            assert_eq!(
                e.endpoint().unwrap_or(""),
                s(&st["endpoint"]),
                "{name}: endpoint"
            );
        }
    }
}

/// `o=- <id> <version> IN ...` lines carry a session id the generator
/// replaced; both sides say the same one here.
fn same_origin(sdp: &str) -> String {
    sdp.split("\r\n")
        .map(|l| {
            if l.starts_with("o=- ") {
                "o=- 1 2 IN IP4 0.0.0.0"
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// J6's `V offer.json`: the session-initiate the Go fake sent, read and
/// written as SDP, is the SDP the Go engine's pion was given from it.
#[test]
fn the_offer_is_the_sdp_go_gives_its_stack() {
    use crate::jingle::parse::parse_stanza;
    use crate::jingle::sdp::{strip_remote_sources, to_sdp};
    let c = load("jitsi/offer.json");
    let j = parse_stanza(s(&c["initiate_xml"])).unwrap();
    let got = same_origin(&strip_remote_sources(&to_sdp(&j)));
    let want = same_origin(s(&c["offer_sdp"]));
    assert_eq!(
        got.split("\r\n").collect::<Vec<_>>(),
        want.split("\r\n").collect::<Vec<_>>()
    );
}

/// J6's `V accept.json`: the SDP the Go engine's pion answered with, written
/// as the session-accept's body, is the body Go's library wrote from it.
#[test]
fn the_accept_is_the_body_go_writes_from_the_answer() {
    use crate::jingle::build::accept_body;
    let c = load("jitsi/accept.json");
    let got = accept_body(s(&c["local_sdp"]));
    let want = s(&c["accept_inner"]);
    assert_eq!(
        got.replace("><", ">\n<").lines().collect::<Vec<_>>(),
        want.replace("><", ">\n<").lines().collect::<Vec<_>>()
    );
}

/// W5's `V live.json`, the offer: a `session-initiate` a real Jicofo sent
/// (docker-jitsi-meet stable-11248-3, kept as it arrived on the wire), read
/// and written as SDP, is the SDP the Go engine's pion was given from it.
/// The fake's offer was written from the shapes the library parses; this one
/// has what a deployment adds: the group after the contents, a
/// `bridge-session`, the sources as a `json-message`, a `traceparent`,
/// `extmap-allow-mixed`, `rtcp-mux` inside the transport, a reflexive
/// candidate with its base, AV1 and VP9, and H264's three format parameters
/// in one `parameter`.
#[test]
fn a_real_jicofo_s_offer_is_the_sdp_go_gives_its_stack() {
    use crate::jingle::parse::parse_stanza;
    use crate::jingle::sdp::{strip_remote_sources, to_sdp};
    let c = load("jitsi/live.json");
    let j = parse_stanza(s(&c["initiate_xml"])).unwrap();
    let got = same_origin(&strip_remote_sources(&to_sdp(&j)));
    let want = same_origin(s(&c["offer_sdp"]));
    assert_eq!(
        got.split("\r\n").collect::<Vec<_>>(),
        want.split("\r\n").collect::<Vec<_>>()
    );
}

/// W5's `V live.json`, what the session keeps of that offer: the session id
/// and the initiator the `session-accept` must name (the focus's own JID on a
/// deployment, not the room's), the data section that makes the bridge an
/// SCTP one, both candidates of each of the three transports (the reflexive
/// one with its base), and no bridge WebSocket.
#[test]
fn a_real_jicofo_s_offer_is_kept_as_the_session_needs_it() {
    use crate::jingle::parse::{DataChannel, Parsed};
    let c = load("jitsi/live.json");
    let p = Parsed::of(s(&c["initiate_xml"]));
    assert_eq!(p.sid, "8k1vkqbdjoecd");
    assert_eq!(p.initiator, "focus@auth.meet.jitsi/focus");
    assert_eq!(
        p.data_channel,
        Some(DataChannel {
            port: "5000".into(),
            protocol: "webrtc-datachannel".into(),
        })
    );
    assert_eq!(p.colibri_ws, "");
    let seen: Vec<[&str; 5]> = p
        .candidates
        .iter()
        .map(|c| [&c.kind, &c.ip, &c.port, &c.rel_addr, &c.rel_port].map(String::as_str))
        .collect();
    let two = [
        ["host", "172.18.0.3", "10000", "", ""],
        ["srflx", "10.1.0.229", "10000", "172.18.0.3", "10000"],
    ];
    assert_eq!(seen, [two, two, two].concat());
    assert!(p.audio_sources.is_empty() && p.video_sources.is_empty());
    let j = p.jingle.unwrap();
    let names: Vec<&str> = j.contents.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["audio", "video", "data"]);
}

/// W5's `V live.json`, the accept: the SDP the Go engine's pion answered that
/// offer with, written as the `session-accept`'s body, is the body Go's
/// library wrote from it.
#[test]
fn the_accept_of_a_real_offer_is_the_body_go_writes() {
    use crate::jingle::build::accept_body;
    let c = load("jitsi/live.json");
    let got = accept_body(s(&c["local_sdp"]));
    let want = s(&c["accept_inner"]);
    assert_eq!(
        got.replace("><", ">\n<").lines().collect::<Vec<_>>(),
        want.replace("><", ">\n<").lines().collect::<Vec<_>>()
    );
}

/// J10's `V relaywin.json`, at the engine pin since the window is sized per
/// leg: the window driven by Go's scripts answers as Go's does at every step:
/// what a room check says, the marks that went out, whether the window is on
/// and full. Every step, sends and echoes too, runs at its script time.
#[test]
fn the_relay_window_answers_go_s_scripts_as_go_does() {
    use crate::relaywin::{default_timing, RelayWindow, Room};
    use std::time::{Duration, Instant};
    let scripts = olc_interop::load_engine("jitsi/relaywin.json");
    assert_eq!(list(&scripts).len(), 4);
    for sc in list(&scripts) {
        let name = s(&sc["name"]);
        let base = Instant::now();
        let mut w = RelayWindow::new(default_timing());
        for (i, step) in list(&sc["steps"]).iter().enumerate() {
            let op = &step["op"];
            let at = base + Duration::from_millis(n(&op["at_ms"]));
            let mut marks: Vec<u64> = Vec::new();
            let mut room = "";
            let mut probe = 0;
            match s(&op["op"]) {
                "sent" => marks.extend(w.sent(n(&op["n"]) as usize, at)),
                "echo" => {
                    w.echo(op["counter"].as_u64().unwrap_or(0), at);
                }
                "room" => match w.room(at) {
                    Room::Open => room = "open",
                    Room::Held => room = "held",
                    Room::Probe(c) => {
                        room = "probe";
                        probe = c;
                        marks.push(c);
                    }
                },
                "reset" => w.reset(),
                other => panic!("{other}"),
            }
            let want_marks: Vec<u64> = list(&step["marks"]).iter().map(n).collect();
            let at_step = format!("{name} step {i} ({})", op["op"]);
            assert_eq!(marks, want_marks, "{at_step}: marks");
            assert_eq!(room, step["room"].as_str().unwrap_or(""), "{at_step}: room");
            assert_eq!(
                probe,
                step["probe"].as_u64().unwrap_or(0),
                "{at_step}: probe"
            );
            assert_eq!(
                w.is_active(),
                step["on"].as_bool().unwrap(),
                "{at_step}: on"
            );
            assert_eq!(
                w.is_held(),
                step["full"].as_bool().unwrap(),
                "{at_step}: full"
            );
        }
    }
}

/// The engine's relay numbers (`jitsi/talk_constants.json`) are this
/// crate's.
#[test]
fn the_relay_numbers_are_the_engines() {
    use crate::relaywin::{
        default_timing, DEAD_AFTER, HORIZON, MARK_EVERY, MIN_WINDOW, PROBE_AFTER, RETRY, WINDOW,
    };
    use std::time::Duration;
    let c = olc_interop::load_engine("jitsi/talk_constants.json");
    let ms = |k: &str| Duration::from_millis(n(&c[k]));
    assert_eq!(n(&c["relay_window"]), WINDOW);
    assert_eq!(n(&c["relay_mark_every"]), MARK_EVERY);
    assert_eq!(ms("relay_horizon_ms"), HORIZON);
    assert_eq!(n(&c["relay_min_window"]), MIN_WINDOW);
    assert_eq!(ms("relay_probe_after_ms"), PROBE_AFTER);
    assert_eq!(ms("relay_dead_after_ms"), DEAD_AFTER);
    assert_eq!(ms("relay_retry_ms"), RETRY);
    let t = default_timing();
    assert_eq!(
        (t.window, t.mark_every, t.horizon, t.min_window),
        (WINDOW, MARK_EVERY, HORIZON, MIN_WINDOW)
    );
}

/// The sized window replays the engine's scripts (`jitsi/relay_sized.json`):
/// `olc_relaywin::Windows` at the engine's timing, key `""`, every step at
/// its virtual time.
#[test]
fn the_sized_window_replays_the_engines_script() {
    use crate::relaywin::default_timing;
    use olc_relaywin::Windows;
    use std::time::{Duration, Instant};
    let scripts = olc_interop::load_engine("jitsi/relay_sized.json");
    assert_eq!(list(&scripts).len(), 4);
    for sc in list(&scripts) {
        let name = s(&sc["name"]);
        let mut w = Windows::new(default_timing());
        let base = Instant::now();
        for (i, step) in list(&sc["steps"]).iter().enumerate() {
            let op = &step["op"];
            let want = &step["want"];
            let at = base + Duration::from_millis(n(&op["at_ms"]));
            let here = format!("{name} step {i} ({})", op["op"]);
            match s(&op["op"]) {
                "sent" => {
                    let (due, counter) = w.sent("", n(&op["n"]) as usize, at);
                    assert_eq!(due, want["due"].as_bool().unwrap_or(false), "{here}: due");
                    assert_eq!(
                        counter,
                        want["counter"].as_u64().unwrap_or(0),
                        "{here}: counter"
                    );
                }
                "echo" => {
                    let counter = op["counter"].as_u64().unwrap_or(0);
                    let (moved, turned_on) = w.apply_echo_at("", counter, Some(at));
                    assert_eq!(
                        moved,
                        want["moved"].as_bool().unwrap_or(false),
                        "{here}: moved"
                    );
                    assert_eq!(
                        turned_on,
                        want["turned_on"].as_bool().unwrap_or(false),
                        "{here}: turned on"
                    );
                }
                "room" => {
                    let a = w.room("", at);
                    assert_eq!(Some(a.ok), want["ok"].as_bool(), "{here}: ok");
                    assert_eq!(
                        a.probe,
                        want["probe"].as_bool().unwrap_or(false),
                        "{here}: probe"
                    );
                    assert_eq!(
                        a.counter,
                        want["counter"].as_u64().unwrap_or(0),
                        "{here}: counter"
                    );
                }
                "size" => {}
                other => panic!("{other}"),
            }
            assert_eq!(w.size(""), n(&want["size"]), "{here}: size");
            let look = w.look("");
            assert_eq!(
                look.is_some_and(|l| l.on),
                want["on"].as_bool().unwrap(),
                "{here}: on"
            );
            assert_eq!(
                look.map_or(0, |l| l.in_flight),
                n(&want["in_flight"]),
                "{here}: in flight"
            );
        }
    }
}

/// Kontur Talk's wire contract, copied from the engine at the pin as it is
/// (`jitsi/ktalk_frames.json`, no envelope), pinned by its sidecar's SHA-256.
#[test]
fn talk_frames_are_the_engines() {
    let raw = olc_interop::load_engine_raw("jitsi/ktalk_frames.json");
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(v["schema"], 2);
    for (k, n) in [
        ("frames", 7),
        ("invalid_frames", 4),
        ("streams", 22),
        ("senders", 7),
    ] {
        assert_eq!(v[k].as_array().unwrap().len(), n, "{k}");
    }
    assert_eq!(
        olc_interop::engine_pin(),
        "0564fb7dd121a162338ad6a6ec8f4e46dd9c789f"
    );
}
