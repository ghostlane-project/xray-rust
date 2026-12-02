// Lab spike, not merged. Portions adapted from kulikov0/whitelist-bypass (MIT),
// relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).
//
// A str0m guest in a DION call: joins the room named by OLC_DION_SLICE_ROOM,
// publishes an 8-byte VP8 sample at 25 fps on mid 12 and counts what arrives
// on mid 14 (the server's screen share). Says on stdout only the `slice:` lines.
// No room link, slug, event id, token or address is ever printed.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use olc_net::http::HttpRequest;
use olc_net::ws;
use olc_rtc::media::{with_codecs, with_extensions, CodecLine, RtpOut, SendLine};
use olc_rtc::peer::{Peer, PeerConfig, PeerEvent};
use olc_rtc::str0m::change::SdpAnswer;
use olc_rtc::str0m::channel::ChannelConfig;
use olc_rtc::str0m::format::{Codec, FormatParams};
use olc_rtc::str0m::media::{Direction, MediaKind, Mid};
use olc_rtc::str0m::rtp::{Extension, RtpPacket};
use olc_rtc::str0m::{Rtc, RtcConfig};
use olc_rtc::DtlsVersion;
use serde_json::{json, Value};

const API: &str = "https://api.dion.vc";
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36";
const ORIGIN: &str = "https://dion.vc";
/// The signalling frame bound: 8 MiB (Go's maxZipBody), the report says the largest seen.
const READ_LIMIT: usize = 8 << 20;
/// The process ends by itself after this, so nothing stays joined to the room.
const LIFETIME: Duration = Duration::from_secs(300);
const VP8_PT: u8 = 96;
const OPUS_PT: u8 = 111;

type Res<T> = Result<T, String>;

fn uuid4() -> String {
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h[0..4].concat(),
        h[4..6].concat(),
        h[6..8].concat(),
        h[8..10].concat(),
        h[10..16].concat()
    )
}

fn identity() -> Vec<(String, String)> {
    let kv = [
        ("User-Agent", UA),
        ("Accept", "*/*"),
        ("Accept-Language", "en"),
        ("Origin", ORIGIN),
        ("Referer", "https://dion.vc/"),
        ("Sec-Fetch-Dest", "empty"),
        ("Sec-Fetch-Mode", "cors"),
        ("Sec-Fetch-Site", "same-site"),
        ("d-platform", "web"),
        ("d-browser-type", "Chrome"),
        ("d-browser-version", "147.0.0.0"),
        ("d-device-type", "pc"),
        ("d-device-brand", "Dell"),
        ("d-device-model", "PC"),
        ("d-os", "Windows"),
        ("d-os-version", "10"),
        ("d-screen-width", "1920"),
        ("d-screen-height", "1080"),
    ];
    let mut v: Vec<(String, String)> = kv.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect();
    v.push(("X-Request-ID".into(), uuid4()));
    v
}

fn say(line: &str) {
    println!("slice: {line}");
    let _ = std::io::stdout().flush();
}

/// Diagnostics on stderr: never a URL, slug, id or token.
fn diag(line: &str) {
    eprintln!("slice-diag: {line}");
}

/// One API call with the web client's identity; the errors name the status only.
async fn call(method: &str, url: &str, body: Option<Value>, bearer: Option<&str>) -> Res<Value> {
    let target = olc_net::stream::parse_url(url).map_err(|_| "bad url".to_owned())?;
    let mut headers = identity();
    let raw = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    if !raw.is_empty() {
        headers.push(("Content-Type".into(), "application/json".into()));
    }
    if let Some(t) = bearer {
        headers.push(("Authorization".into(), format!("Bearer {t}")));
    }
    let hv: Vec<(&str, &str)> = headers.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let req = HttpRequest {
        method,
        host: &target.authority,
        path: &target.path,
        headers: &hv,
        body: &raw,
        max_body: 1 << 20,
        timeout: Duration::from_secs(15),
    };
    let resp = olc_net::retry::fetch(&target, &req)
        .await
        .map_err(|e| format!("transport: {e}"))?;
    if resp.status != 200 && resp.status != 201 {
        return Err(format!(
            "status {}: {}",
            resp.status,
            String::from_utf8_lossy(&resp.body[..resp.body.len().min(200)])
        ));
    }
    serde_json::from_slice(&resp.body).map_err(|e| format!("decode: {e}"))
}

fn zip(v: &Value) -> String {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(v.to_string().as_bytes()).unwrap();
    STANDARD.encode(gz.finish().unwrap())
}

fn unzip(s: &str) -> Res<Value> {
    let raw = STANDARD.decode(s).map_err(|e| format!("base64: {e}"))?;
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(&raw[..])
        .take(8 << 20)
        .read_to_end(&mut out)
        .map_err(|e| format!("gzip: {e}"))?;
    serde_json::from_slice(&out).map_err(|e| format!("json: {e}"))
}

fn slug_of(room: &str) -> String {
    let s = room.trim();
    let s = s.rsplit_once("/event/").map_or(s, |(_, r)| r);
    let s = s.strip_prefix("dion://").unwrap_or(s);
    s.split(['?', '#']).next().unwrap_or("").trim_end_matches('/').to_owned()
}

// ---- the offer ----

const LINES: [(MediaKind, Direction, &str, &str); 17] = [
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Video"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Video"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Video"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Video"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Video"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Video"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Video"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Video"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Video"),
    (MediaKind::Audio, Direction::RecvOnly, "RecvOnly", "Audio"),
    (MediaKind::Audio, Direction::SendOnly, "SendOnly", "Audio"),
    (MediaKind::Audio, Direction::SendOnly, "SendOnly", "AudioScreenSharing"),
    (MediaKind::Video, Direction::SendOnly, "SendOnly", "Video"),
    (MediaKind::Video, Direction::SendOnly, "SendOnly", "ScreenSharing"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "ScreenSharing"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Video"),
    (MediaKind::Video, Direction::RecvOnly, "RecvOnly", "Padding"),
];
const CHANNELS: [&str; 5] = ["vad", "stats", "speed", "video_quality", "media_messages"];

fn tune(config: RtcConfig) -> RtcConfig {
    let codecs = [
        CodecLine::video(VP8_PT, None, Codec::Vp8, FormatParams::default()),
        CodecLine::opus(
            OPUS_PT,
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

/// The offer as posted: the origin names no user, only the published line (mid 12) declares a stream.
fn as_posted(sdp: &str) -> String {
    const DECLARES: [&str; 3] = ["a=ssrc:", "a=ssrc-group:", "a=msid:"];
    let mut out = String::new();
    let mut lines = sdp.split_inclusive("\r\n").peekable();
    let mut section: Vec<&str> = Vec::new();
    while let Some(line) = lines.next() {
        section.push(line);
        if lines.peek().is_none_or(|n| n.starts_with("m=")) {
            let media = section[0].starts_with("m=");
            let keeps = !section.iter().any(|l| l.trim_end() == "a=recvonly");
            // pion negotiates no RTX here: its offer has no FID group and one SSRC.
            let rtx: Option<String> = section
                .iter()
                .find_map(|l| l.strip_prefix("a=ssrc-group:FID "))
                .and_then(|g| g.split_whitespace().nth(1).map(str::to_owned));
            for l in section.drain(..) {
                if media && !keeps && DECLARES.iter().any(|d| l.starts_with(d)) {
                    continue;
                }
                if l.starts_with("a=ssrc-group:FID ")
                    || rtx.as_ref().is_some_and(|r| l.starts_with(&format!("a=ssrc:{r} ")))
                {
                    continue;
                }
                if !media && l.starts_with("o=") {
                    let rest = l.split_once(' ').map_or("\r\n", |(_, r)| r);
                    out.push_str("o=- ");
                    out.push_str(rest);
                } else if !media && l.starts_with("a=msid-semantic:") {
                    out.push_str("a=msid-semantic:WMS *\r\n");
                } else {
                    out.push_str(l);
                }
            }
        }
    }
    out
}

/// An SDP without what is per session or per host (ICE credentials, fingerprint, candidates, origin).
fn sanitized(sdp: &str) -> String {
    sdp.lines()
        .filter(|l| {
            !(l.starts_with("a=ice-")
                || l.starts_with("a=fingerprint")
                || l.starts_with("a=candidate")
                || l.starts_with("c=")
                || l.starts_with("o="))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ---- counting ----

#[derive(Default)]
struct Rx {
    by_ssrc: HashMap<u32, (u64, u64)>,
}

/// The VP8 payload descriptor's length (RFC 7741).
fn descriptor_len(p: &[u8]) -> usize {
    let mut n = 1;
    if p.first().is_some_and(|b| b & 0x80 != 0) && p.len() > 1 {
        let x = p[1];
        n += 1;
        if x & 0x80 != 0 {
            n += if p.get(2).is_some_and(|b| b & 0x80 != 0) { 2 } else { 1 };
        }
        if x & 0x40 != 0 {
            n += 1;
        }
        if x & 0x30 != 0 {
            n += 1;
        }
    }
    n
}

fn is_keyframe(p: &[u8]) -> bool {
    let n = descriptor_len(p);
    p.len() >= n + 6 && p[n..n + 6] == [0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a]
}

enum Sig {
    Frame { method: String, params: Value, code: Option<i64> },
    Closed(String),
}

async fn run(room: &str) -> Res<()> {
    let started = Instant::now();
    let slug = slug_of(room);
    if slug.is_empty() {
        return Err("no room".into());
    }
    // lookup + guest
    let ev = call("GET", &format!("{API}/conference/v1/events/slug/{slug}"), None, None)
        .await
        .map_err(|e| format!("lookup: {e}"))?;
    let event_id = ev["id"].as_str().ok_or("lookup: no event id")?.to_owned();
    let g = call(
        "POST",
        &format!("{API}/platform/v1/users/register/guest"),
        Some(json!({"event_id": event_id, "name": "slice-rust"})),
        None,
    )
    .await
    .map_err(|e| format!("register: {e}"))?;
    let token = g["access_token"].as_str().ok_or("register: no access token")?.to_owned();
    diag("guest registered");
    let session_id = uuid4();
    let w = call(
        "POST",
        &format!("{API}/conference/v1/connect/wss"),
        Some(json!({"session_id": session_id})),
        Some(&token),
    )
    .await
    .map_err(|e| format!("connect/wss: {e}"))?;
    let mut wss = w["url"].as_str().ok_or("connect/wss: no url")?.to_owned();
    if !wss.contains("socket_version=") {
        wss.push(if wss.contains('?') { '&' } else { '?' });
        wss.push_str("socket_version=2.0");
    }
    // the socket
    let target = olc_net::stream::parse_url(&wss).map_err(|_| "wss url".to_owned())?;
    let stream = olc_net::stream::dial(&target).await.map_err(|e| format!("wss dial: {e}"))?;
    let ident = identity();
    let hv: Vec<(&str, &str)> = ident.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let req = ws::Request {
        host: &target.authority,
        path: &target.path,
        headers: &hv,
        read_limit: READ_LIMIT,
        timeout: Duration::from_secs(10),
    };
    let (mut reader, writer) = ws::handshake(stream, &req)
        .await
        .map_err(|e| format!("wss handshake: {e}"))?;
    let frame_max = Arc::new(Mutex::new(0usize));
    let (sig_tx, mut sig_rx) = tokio::sync::mpsc::channel::<Sig>(256);
    let fm = frame_max.clone();
    tokio::spawn(async move {
        loop {
            match reader.next().await {
                Ok(ws::Message::Text(t)) => {
                    {
                        let mut m = fm.lock().unwrap();
                        *m = (*m).max(t.len());
                    }
                    let Ok(v) = serde_json::from_str::<Value>(&t) else { continue };
                    let method = v["method"].as_str().unwrap_or("").to_owned();
                    let code = v["error"]["code"].as_i64();
                    let params = v["params"].clone();
                    if sig_tx.send(Sig::Frame { method, params, code }).await.is_err() {
                        return;
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    let _ = sig_tx.send(Sig::Closed(e.to_string())).await;
                    return;
                }
            }
        }
    });
    let send = |method: &str, params: Value| {
        let w = writer.clone();
        let text = json!({"jsonrpc": "2.0", "method": method, "params": params}).to_string();
        async move { w.send_text(&text).await.map_err(|e| format!("write: {e}")) }
    };
    // connected notice
    match tokio::time::timeout(Duration::from_secs(15), sig_rx.recv()).await {
        Ok(Some(Sig::Frame { method, .. })) if method == "server:notify:main:connected" => {}
        Ok(Some(Sig::Frame { method, .. })) => return Err(format!("first frame was {method}")),
        _ => return Err("no connected notice".into()),
    }
    diag("signalling connected");
    send(
        "client:main:request:subscribe:conference",
        json!({
            "event_id": event_id,
            "conf_user_session_id": session_id,
            "main_user_session_id": null,
            "product_version": "6.14.0",
            "subscription_version": "2.0",
        }),
    )
    .await?;
    let ice: Vec<Value> = loop {
        match tokio::time::timeout(Duration::from_secs(15), sig_rx.recv()).await {
            Ok(Some(Sig::Frame { method, params, .. })) if method == "server:you_joined" => {
                break params["ice_servers"].as_array().cloned().unwrap_or_default();
            }
            Ok(Some(Sig::Closed(e))) => return Err(format!("socket closed before you_joined: {e}")),
            Ok(Some(_)) => {}
            _ => return Err("no you_joined".into()),
        }
    };
    diag(&format!("you_joined, {} ice servers", ice.len()));
    // the peer
    olc_rtc::init();
    let mut turn = Vec::new();
    for s in &ice {
        let urls: Vec<String> = s["urls"]
            .as_array()
            .map(|a| a.iter().filter_map(|u| u.as_str().map(str::to_owned)).collect())
            .unwrap_or_default();
        turn.extend(olc_rtc::turn::servers(
            &urls,
            s["username"].as_str().unwrap_or(""),
            s["credential"].as_str().unwrap_or(""),
        ));
    }
    let host_ip = olc_rtc::ice::default_ipv4().map_err(|e| format!("route: {e}"))?;
    let cfg = PeerConfig {
        name: "dion-slice",
        crypto: olc_rtc::crypto(),
        dtls_version: DtlsVersion::Dtls12,
        host_ip,
        sctp_max_buffered: 128 * 1024,
        turn,
        relay_only: false,
        ice_mode: olc_rtc::peer::IceMode::Udp,
    };
    let (peer, mut events) = Peer::start_tuned(&cfg, tune).map_err(|e| format!("peer: {e}"))?;
    let offered = peer.with_rtc(|rtc: &mut Rtc| {
        let mut api = rtc.sdp_api();
        for (i, (kind, dir, _, _)) in LINES.iter().enumerate() {
            if i == 12 {
                api.add_media(*kind, *dir, Some("olcrtc".into()), Some("video".into()), None);
            } else {
                api.add_media(*kind, *dir, None, None, None);
            }
        }
        for (i, label) in CHANNELS.iter().enumerate() {
            api.add_channel_with_config(ChannelConfig {
                label: (*label).to_owned(),
                negotiated: Some(i as u16),
                ..ChannelConfig::default()
            });
        }
        api.apply()
    });
    let Some((offer, pending)) = offered else {
        return Err("no offer was made".into());
    };
    let sdp = as_posted(&offer.to_sdp_string());
    if std::env::var("SLICE_DUMP").is_ok() {
        diag(&format!("MY OFFER:\n{}", sanitized(&sdp)));
    }
    let transceivers: Vec<Value> = LINES
        .iter()
        .enumerate()
        .map(|(i, (_, _, dir, ctype))| {
            json!({"transceiver_id": i.to_string(), "session_id": "", "direction": dir, "ctype": ctype})
        })
        .collect();
    let channels: Vec<Value> = CHANNELS.iter().enumerate().map(|(i, l)| json!({"id": i, "label": l})).collect();
    let host = peer.gather().map_err(|e| format!("gather: {e}"))?;
    send(
        "client:request:media:sdp_offer",
        json!({
            "mic_state": false,
            "cam_state": false,
            "noise_suppression_state": true,
            "video_quality": null,
            "screen_sharing_quality": "default",
            "datachannels": channels,
            "transceivers": transceivers,
            "offer": zip(&json!({"type": "offer", "sdp": sdp})),
        }),
    )
    .await?;
    diag("offer sent");
    let answer = loop {
        match tokio::time::timeout(Duration::from_secs(20), sig_rx.recv()).await {
            Ok(Some(Sig::Frame { method, params, .. })) if method == "server:sdp_answer" => {
                let env = unzip(params["answer"].as_str().unwrap_or(""))?;
                break env["sdp"].as_str().unwrap_or("").to_owned();
            }
            Ok(Some(Sig::Closed(e))) => return Err(format!("socket closed before the answer: {e}")),
            Ok(Some(_)) => {}
            _ => return Err("no sdp_answer".into()),
        }
    };
    if std::env::var("SLICE_DUMP").is_ok() {
        diag(&format!("THEIR ANSWER:\n{}", sanitized(&answer)));
    }
    let lines = answer.lines().filter(|l| l.starts_with("m=")).count();
    let cands = answer.lines().filter(|l| l.starts_with("a=candidate:")).count();
    diag(&format!("answer: {lines} m-lines, {cands} candidates"));
    let parsed = SdpAnswer::from_sdp_string(&answer).map_err(|e| format!("answer parse: {e}"))?;
    peer.with_rtc(|rtc| rtc.sdp_api().accept_answer(pending, parsed))
        .map_err(|e| format!("accept answer: {e}"))?;
    let ufrag = peer.creds().ufrag.clone();
    let cand_msg = |c: &str| {
        let c = c.strip_prefix("a=").unwrap_or(c);
        let one = json!({"candidate": c, "sdpMid": "0", "sdpMLineIndex": 0, "usernameFragment": ufrag});
        zip(&json!({"candidates": [STANDARD.encode(one.to_string())]}))
    };
    if let Some(h) = host {
        send("client:request:send_ice_candidates_zip", Value::String(cand_msg(&h))).await?;
    }
    // media
    let vp8 = peer.with_rtc(|rtc| rtc.codec_config().find(|p| p.spec().codec == Codec::Vp8).map(|p| p.pt()));
    let Some(pt) = vp8 else { return Err("the answer left no VP8".into()) };
    let mut line = SendLine::new(Mid::from("12"), None, pt);
    diag(&format!("keep mid on every packet: {}", line.keep_mid_rid(&peer)));
    let rx = Arc::new(Mutex::new(Rx::default()));
    let rx2 = rx.clone();
    peer.set_rtp_sink(Some(Box::new(move |p: &RtpPacket| {
        if *p.header.payload_type != VP8_PT {
            return;
        }
        let mut r = rx2.lock().unwrap();
        let e = r.by_ssrc.entry(*p.header.ssrc).or_default();
        e.0 += 1;
        if is_keyframe(&p.payload) {
            e.1 += 1;
        }
    })));
    // the loop
    let mut connected = false;
    let mut tx_packets = 0u64;
    let (mut seq, mut ts) = (0u16, 0u32);
    let mut media = tokio::time::interval(Duration::from_millis(40));
    let mut second = tokio::time::interval(Duration::from_secs(1));
    let mut ask = tokio::time::interval(Duration::from_secs(2));
    let mut sharer: Option<(String, String)> = None;
    let mut screen_ok = false;
    let mut told_mid14 = false;
    let deadline = tokio::time::sleep(LIFETIME);
    tokio::pin!(deadline);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("signal: {e}"))?;
    let result: Res<()> = loop {
        tokio::select! {
            () = &mut deadline => break Ok(()),
            _ = term.recv() => break Ok(()),
            _ = tokio::signal::ctrl_c() => break Ok(()),
            ev = events.recv() => match ev {
                Some(PeerEvent::Connected) => {
                    connected = true;
                    diag(&format!("join-to-connected ms={}", started.elapsed().as_millis()));
                    say("ice connected");
                    let _ = send("client:request:cam_state_change", json!({"state": true})).await;
                }
                Some(PeerEvent::IceState(s)) => diag(&format!("ice {s:?}")),
                Some(PeerEvent::LocalCandidate(c)) => {
                    let _ = send("client:request:send_ice_candidates_zip", Value::String(cand_msg(&c))).await;
                }
                Some(PeerEvent::Failed(e)) => break Err(format!("peer failed: {e}")),
                Some(PeerEvent::Closed(e)) => break Err(format!("peer closed: {e}")),
                Some(_) => {}
                None => break Err("peer events ended".into()),
            },
            s = sig_rx.recv() => match s {
                Some(Sig::Frame { method, params, code }) => {
                    match method.as_str() {
                        "server:response:conf_speakers_state_zip" => {
                            if let Some(v) = params.as_str().and_then(|z| unzip(z).ok()) {
                                let sh = &v["screensharing"];
                                if let Some(sid) = sh["session_id"].as_str().filter(|s| !s.is_empty()) {
                                    sharer = Some((sid.to_owned(), sh["user_id"].as_str().unwrap_or("").to_owned()));
                                }
                            }
                        }
                        "server:response:get_screensharing_from_user" => {
                            diag(&format!("screen share answer code={}", code.unwrap_or(0)));
                            if code.is_none() { screen_ok = true; }
                        }
                        "server:you_kicked" => break Err("you_kicked".into()),
                        other => diag(&format!("frame {other}")),
                    }
                }
                Some(Sig::Closed(e)) => break Err(format!("signalling closed: {e}")),
                None => break Err("signalling ended".into()),
            },
            _ = media.tick(), if connected => {
                let sample = [0x10u8, 0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, 0x40, 0x01];
                let out = RtpOut { seq, timestamp: ts, marker: true, payload: sample.to_vec() };
                if let Some(n) = line.write(&peer, Instant::now(), std::iter::once(out)) {
                    if n > 0 { tx_packets += n as u64; }
                }
                seq = seq.wrapping_add(1);
                ts = ts.wrapping_add(3600);
            }
            _ = ask.tick(), if connected && !screen_ok => {
                let _ = send("client:request:conf_speakers_state_zip", Value::String(zip(&json!({
                    "session_ids": [],
                    "tile_params": {"mode": "mosaic", "mosaic_params": {"max_tiles_count": 9}, "is_mode_blocked": false},
                    "input_video_quality": "auto",
                    "screen_params": {"height": 720, "width": 1280},
                })))).await;
                if let Some((sid, uid)) = &sharer {
                    let _ = send("client:request:get_screensharing_from_user",
                        json!({"session_id": sid, "transceiver_id": "14", "user_id": uid})).await;
                }
            }
            _ = second.tick(), if connected => {
                say(&format!("tx mid12 packets={tx_packets}"));
                diag(&format!("udp out={} in={} refused={}", peer.udp_out(), peer.udp_in(), peer.rtp_refused()));
                let ssrc = peer.with_rtc(|rtc| {
                    rtc.direct_api().stream_rx_by_mid(Mid::from("14"), None).map(|s| *s.ssrc())
                });
                let r = rx.lock().unwrap();
                let (p, k) = ssrc.and_then(|s| r.by_ssrc.get(&s).copied()).unwrap_or((0, 0));
                if ssrc.is_none() && !told_mid14 && !r.by_ssrc.is_empty() {
                    told_mid14 = true;
                    diag(&format!("mid 14 has no stream; {} video ssrcs heard", r.by_ssrc.len()));
                }
                say(&format!("rx mid14 packets={p} keyframes={k}"));
                say(&format!("frame max={}", *frame_max.lock().unwrap()));
            }
        }
    };
    say(&format!("frame max={}", *frame_max.lock().unwrap()));
    peer.set_rtp_sink(None);
    peer.close();
    writer.close().await;
    result
}

#[tokio::main]
async fn main() {
    #[cfg(feature = "shaped-tls")]
    if let Err(e) = olc_net::shaped_tls::install(olc_net::shaped_tls::FINGERPRINT) {
        diag(&format!("tls: {e}"));
        std::process::exit(2);
    }
    let Ok(room) = std::env::var("OLC_DION_SLICE_ROOM") else {
        diag("no OLC_DION_SLICE_ROOM");
        std::process::exit(2);
    };
    if let Err(e) = run(&room).await {
        diag(&format!("ended: {e}"));
        std::process::exit(1);
    }
}
