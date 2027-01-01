// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The session against an SFU of this module: a socket that speaks the
//! signalling, and a peer connection of its own for each of the guest's two.

use std::net::Ipv4Addr;
use std::sync::atomic::AtomicUsize;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use olc_rtc::str0m::media::KeyframeRequestKind;
use olc_vp8channel::wire::{epoch_header, VP8_INTERFRAME};
use serde_json::json;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpListener;
use tokio::time::timeout;

use super::*;

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// A frame that says it is no keyframe.
fn frame(n: u8) -> Vec<u8> {
    let mut f = epoch_header(1, 2, 3).to_vec();
    f[0] |= VP8_INTERFRAME;
    f.resize(f.len() + 100, n);
    f
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    timeout(Duration::from_secs(20), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out: {what}"));
}

fn peer_config() -> PeerConfig {
    PeerConfig {
        name: "sfu",
        crypto: olc_rtc::crypto(),
        dtls_version: DtlsVersion::Dtls12,
        host_ip: LOOPBACK,
        sctp_max_buffered: SCTP_BUFFERED,
        turn: Vec::new(),
        relay_only: false,
        ice_mode: IceMode::Udp,
    }
}

fn sfu_peer() -> (Peer, Arc<Mutex<Vec<Vec<u8>>>>) {
    let (peer, mut events) = Peer::start_tuned(&peer_config(), tune).unwrap();
    // The driver ends when its events' receiver goes.
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = got.clone();
    peer.set_rtp_sink(Some(Box::new(move |p: &RtpPacket| {
        lock(&sink).push(p.payload.to_vec());
    })));
    (peer, got)
}

/// What the SFU keeps.
#[derive(Default)]
struct Sfu {
    /// The guest's messages, in order.
    got: Mutex<Vec<Value>>,
    /// The socket of the newest join.
    write: tokio::sync::Mutex<Option<OwnedWriteHalf>>,
    /// The subscriber's sender and the publisher's receiver, newest join.
    sub: Mutex<Option<(Peer, Mid)>>,
    publisher: Mutex<Option<(Peer, Mid)>>,
    /// The RTP payloads the publisher sent.
    heard: Mutex<Arc<Mutex<Vec<Vec<u8>>>>>,
    joins: AtomicUsize,
    /// The hello is answered with nothing.
    mute: AtomicBool,
    /// Nothing is read after the hello.
    deaf: AtomicBool,
}

impl Sfu {
    async fn start() -> (Arc<Self>, String) {
        olc_rtc::init();
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/join", ln.local_addr().unwrap());
        let sfu = Arc::new(Self::default());
        let server = sfu.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = ln.accept().await {
                tokio::spawn(server.clone().serve(stream));
            }
        });
        (sfu, url)
    }

    async fn send(&self, message: Value) {
        let text = message.to_string().into_bytes();
        let mut frame = vec![0x81];
        if text.len() < 126 {
            frame.push(u8::try_from(text.len()).unwrap());
        } else if text.len() <= usize::from(u16::MAX) {
            frame.push(126);
            frame.extend(u16::try_from(text.len()).unwrap().to_be_bytes());
        } else {
            frame.push(127);
            frame.extend((text.len() as u64).to_be_bytes());
        }
        frame.extend(text);
        if let Some(w) = self.write.lock().await.as_mut() {
            let _ = w.write_all(&frame).await;
        }
    }

    async fn hang_up(&self) {
        self.write.lock().await.take();
    }

    async fn serve(self: Arc<Self>, stream: tokio::net::TcpStream) {
        let (mut read, mut write) = stream.into_split();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if read.read_exact(&mut byte).await.is_err() {
                return;
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let key = head
            .lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap();
        let mut hash = Sha1::new();
        hash.update(key.as_bytes());
        hash.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let reply = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            STANDARD.encode(hash.finalize())
        );
        write.write_all(reply.as_bytes()).await.unwrap();
        *self.write.lock().await = Some(write);
        let mut pending = None;
        loop {
            let mut h = [0u8; 2];
            if read.read_exact(&mut h).await.is_err() {
                return;
            }
            let len = match h[1] & 0x7f {
                126 => u64::from(read.read_u16().await.unwrap()),
                127 => read.read_u64().await.unwrap(),
                n => u64::from(n),
            };
            let mut mask = [0u8; 4];
            read.read_exact(&mut mask).await.unwrap();
            let mut payload = vec![0; usize::try_from(len).unwrap()];
            read.read_exact(&mut payload).await.unwrap();
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
            if h[0] & 0x0f != 1 {
                continue;
            }
            let m: Value = serde_json::from_slice(&payload).unwrap();
            lock(&self.got).push(m.clone());
            self.answer(&m, &mut pending).await;
            if self.deaf.load(Ordering::SeqCst) {
                return std::future::pending().await;
            }
        }
    }

    async fn answer(&self, m: &Value, pending: &mut Option<SdpPendingOffer>) {
        if m.get("hello").is_some() {
            self.joins.fetch_add(1, Ordering::SeqCst);
            if self.mute.load(Ordering::SeqCst) {
                return;
            }
            self.send(
                json!({"uid": "hello-1", "serverHello": {"rtcConfiguration": {"iceServers": []}}}),
            )
            .await;
            let (peer, _) = sfu_peer();
            let (offer, waiting, mid) = peer
                .with_rtc(|rtc| {
                    let mut api = rtc.sdp_api();
                    let mid =
                        api.add_media(MediaKind::Video, Direction::SendOnly, None, None, None);
                    api.apply().map(|(o, p)| (o, p, mid))
                })
                .unwrap();
            *pending = Some(waiting);
            let line = peer.gather().unwrap().unwrap();
            *lock(&self.sub) = Some((peer, mid));
            self.send(json!({"uid": "offer-1", "subscriberSdpOffer": {"pcSeq": 7, "sdp": offer.to_sdp_string()}}))
                .await;
            self.send(json!({"webrtcIceCandidate": {"candidate": line, "target": "SUBSCRIBER"}}))
                .await;
        } else if let Some(answer) = m.get("subscriberSdpAnswer") {
            let answer = SdpAnswer::from_sdp_string(answer["sdp"].as_str().unwrap()).unwrap();
            let peer = lock(&self.sub).as_ref().unwrap().0.clone();
            peer.with_rtc(|rtc| rtc.sdp_api().accept_answer(pending.take().unwrap(), answer))
                .unwrap();
        } else if let Some(offer) = m.get("publisherSdpOffer") {
            let (peer, heard) = sfu_peer();
            let mid = Mid::from(offer["tracks"][0]["mid"].as_str().unwrap());
            let line = peer.gather().unwrap().unwrap();
            let offer = SdpOffer::from_sdp_string(offer["sdp"].as_str().unwrap()).unwrap();
            let answer = peer
                .with_rtc(|rtc| rtc.sdp_api().accept_offer(offer))
                .unwrap()
                .to_sdp_string();
            *lock(&self.heard) = heard;
            *lock(&self.publisher) = Some((peer, mid));
            self.send(json!({"uid": "answer-1", "publisherSdpAnswer": {"sdp": answer}}))
                .await;
            self.send(json!({"webrtcIceCandidate": {"candidate": line, "target": "PUBLISHER"}}))
                .await;
        } else if m.get("webrtcIceCandidate").is_some() {
            let c = &m["webrtcIceCandidate"];
            let candidate = Candidate::from_sdp_string(c["candidate"].as_str().unwrap()).unwrap();
            let side = if c["target"] == "PUBLISHER" {
                &self.publisher
            } else {
                &self.sub
            };
            let peer = lock(side).as_ref().map(|p| p.0.clone());
            if let Some(peer) = peer {
                peer.add_remote_candidate(candidate);
            }
        } else if m.get("leave").is_some() {
            self.send(json!({"uid": m["uid"], "ack": {"status": {"code": "OK"}}}))
                .await;
        }
    }

    /// The guest's messages by their key.
    fn kinds(&self) -> Vec<String> {
        lock(&self.got)
            .iter()
            .map(|m| {
                m.as_object()
                    .unwrap()
                    .keys()
                    .find(|k| *k != "uid")
                    .unwrap()
                    .clone()
            })
            .collect()
    }

    fn first(&self, kind: &str) -> Value {
        lock(&self.got)
            .iter()
            .find(|m| m.get(kind).is_some())
            .cloned()
            .unwrap_or_else(|| panic!("no {kind}"))
    }

    /// The room's video: a frame sent down the subscriber.
    fn speak(&self, packetizer: &mut Packetizer, sample: &[u8]) {
        let (peer, mid) = lock(&self.sub).clone().unwrap();
        let pt = peer
            .with_rtc(|rtc| {
                rtc.codec_config()
                    .find(|p| p.spec().codec == Codec::Vp8)
                    .map(|p| p.pt())
            })
            .unwrap();
        let _ = SendLine::new(mid, None, pt).write(
            &peer,
            Instant::now(),
            packetizer.frame(sample).into_iter().map(|p| RtpOut {
                seq: p.seq,
                timestamp: p.timestamp,
                marker: p.marker,
                payload: p.payload,
            }),
        );
    }
}

fn credentials(url: &str) -> Credentials {
    Credentials {
        url: Zeroizing::new(url.to_owned()),
        peer_id: Zeroizing::new("made-up-peer".into()),
        room_id: Zeroizing::new("made-up-room".into()),
        credentials: Zeroizing::new("made-up-words".into()),
        room_url: Zeroizing::default(),
    }
}

fn session(url: &str) -> (Arc<Session>, mpsc::Receiver<EngineEvent>) {
    Session::new(Settings {
        credentials: credentials(url),
        name: "A Guest".into(),
        host_ip: Some(LOOPBACK),
        refresh: None,
        waits: Waits {
            media: Duration::from_secs(10),
            publisher_after: Duration::from_millis(20),
            after_leave: Duration::from_millis(10),
            before_rejoin: Duration::from_millis(10),
            ..Waits::default()
        },
        max_joins: 0,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_goes_as_the_engines_and_carries_both_ways() {
    let (sfu, url) = Sfu::start().await;
    let (s, mut events) = session(&url);
    let heard = Arc::new(Mutex::new(Vec::new()));
    let sink = heard.clone();
    s.set_frame_handler(Some(Arc::new(move |f: &[u8]| lock(&sink).push(f.to_vec()))));
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    s.set_keyframe_handler(Some(Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
    })));
    s.connect().await.unwrap();
    assert!(s.can_send());
    assert_eq!(s.carrier(), Carrier::Vp8Sparing);

    until("the publisher's offer", || {
        sfu.kinds().iter().any(|k| k == "publisherSdpOffer")
    })
    .await;
    let kinds: Vec<String> = sfu
        .kinds()
        .into_iter()
        .filter(|k| k != "webrtcIceCandidate" && k != "ping")
        .collect();
    assert_eq!(
        kinds[..6],
        [
            "hello",
            "ack",
            "subscriberSdpAnswer",
            "ack",
            "setSlots",
            "publisherSdpOffer"
        ]
    );
    let hello = &sfu.first("hello")["hello"];
    assert_eq!(hello["participantId"], "made-up-peer");
    assert_eq!(hello["roomId"], "made-up-room");
    assert_eq!(hello["credentials"], "made-up-words");
    assert_eq!(hello["serviceName"], "telemost");
    assert_eq!(hello["participantMeta"]["name"], "A Guest");
    assert_eq!(hello["sendVideo"], true);
    assert_eq!(hello["disableSubscriberAudio"], true);
    assert_eq!(
        hello["capabilitiesOffer"]["offerAnswerMode"],
        json!(["SEPARATE"])
    );
    assert_eq!(hello["capabilitiesOffer"].as_object().unwrap().len(), 31);
    assert_eq!(
        sfu.first("subscriberSdpAnswer")["subscriberSdpAnswer"]["pcSeq"],
        7
    );
    let slots = sfu.first("setSlots")["setSlots"]["slots"].clone();
    assert_eq!(slots.as_array().unwrap().len(), wire::SLOTS);
    let track = sfu.first("publisherSdpOffer")["publisherSdpOffer"]["tracks"][0].clone();
    assert_eq!(track["kind"], "VIDEO");
    assert_eq!(track["label"], s.track.as_str());

    // Up: what the session writes reaches the SFU.
    until("the publisher's media", || {
        s.write_sample(&frame(1));
        !lock(&lock(&sfu.heard)).is_empty()
    })
    .await;
    // Down: what the room says reaches the handler.
    let mut packetizer = Packetizer::new(Payloader::Vp8(Vp8Payloader::with_picture_id(0)), 9, 9);
    until("the room's video", || {
        sfu.speak(&mut packetizer, &frame(2));
        !lock(&heard).is_empty()
    })
    .await;
    assert_eq!(lock(&heard)[0], frame(2));
    assert!(s.rtp_held_bytes().is_some());

    // The relay asks for a keyframe.
    until("a keyframe request reaching the handler", || {
        s.write_sample(&frame(1));
        let (peer, mid) = lock(&sfu.publisher).clone().unwrap();
        peer.with_rtc(|rtc| {
            if let Some(rx) = rtc.direct_api().stream_rx_by_mid(mid, None) {
                rx.request_keyframe(KeyframeRequestKind::Pli);
            }
        });
        asked.load(Ordering::SeqCst) > 0
    })
    .await;

    sfu.send(json!({"uid": "p", "ping": {}})).await;
    sfu.send(json!({"uid": "u", "updateDescription": {}})).await;
    until("the pong and the ack", || {
        let got = lock(&sfu.got);
        got.iter()
            .any(|m| m["uid"] == "p" && m.get("pong").is_some())
            && got
                .iter()
                .any(|m| m["uid"] == "u" && m.get("ack").is_some())
    })
    .await;

    sfu.send(json!({"conference": {"state": "ENDED"}})).await;
    let event = timeout(Duration::from_secs(5), events.recv())
        .await
        .unwrap();
    assert_eq!(event, Some(EngineEvent::Ended(ENDED_REASON.into())));
    assert_eq!(
        sfu.joins.load(Ordering::SeqCst),
        1,
        "no rejoin of an ended call"
    );
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_says_goodbye_and_waits_for_the_answer() {
    let (sfu, url) = Sfu::start().await;
    let (s, _events) = session(&url);
    s.connect().await.unwrap();
    let began = Instant::now();
    s.shutdown().await;
    assert!(sfu.kinds().iter().any(|k| k == "leave"));
    assert!(began.elapsed() < Duration::from_secs(4));
    assert!(!s.can_send());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_socket_is_a_rejoin() {
    let (sfu, url) = Sfu::start().await;
    let (s, mut events) = session(&url);
    s.supervise();
    s.connect().await.unwrap();
    sfu.hang_up().await;
    let event = timeout(Duration::from_secs(20), events.recv())
        .await
        .unwrap();
    assert_eq!(event, Some(EngineEvent::Reconnected));
    assert_eq!(sfu.joins.load(Ordering::SeqCst), 2);
    assert!(s.can_send());
    s.shutdown().await;
}

/// A rejoin's join can be lost before the rejoin is over: nobody says it
/// again, so that is served after it.
#[tokio::test(flavor = "multi_thread")]
async fn a_join_lost_while_a_rejoin_ends_is_a_rejoin() {
    let (sfu, url) = Sfu::start().await;
    let (s, mut events) = session(&url);
    s.connect().await.unwrap();
    s.supervise();
    let generation = s.current().unwrap();
    s.reconnecting.store(true, Ordering::Release);
    sfu.hang_up().await;
    until("the loss", || generation.done.is_cancelled()).await;
    s.reconnecting.store(false, Ordering::Release);
    let event = timeout(Duration::from_secs(20), events.recv())
        .await
        .expect("a rejoin");
    assert_eq!(event, Some(EngineEvent::Reconnected));
    // The old join's end was no loss of its own: one rejoin, not two.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(sfu.joins.load(Ordering::SeqCst), 2);
    assert!(s.can_send());
    s.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_join_leaves_nothing_behind() {
    let (sfu, url) = Sfu::start().await;
    sfu.mute.store(true, Ordering::SeqCst);
    let (s, _events) = session(&url);
    s.supervise();
    let left = Arc::downgrade(&s);
    let joining = tokio::spawn(async move { s.connect().await });
    until("the hello", || sfu.joins.load(Ordering::SeqCst) == 1).await;
    joining.abort();
    until("the session's end", || left.strong_count() == 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_does_not_read_keeps_no_join() {
    let (sfu, url) = Sfu::start().await;
    sfu.mute.store(true, Ordering::SeqCst);
    sfu.deaf.store(true, Ordering::SeqCst);
    let (mut s, _events) = session(&url);
    {
        let waits = &mut Arc::get_mut(&mut s).unwrap().waits;
        waits.write = Duration::from_millis(300);
        waits.leave = Duration::from_millis(10);
        waits.ws_ping = Duration::from_millis(50);
    }
    let joining = tokio::spawn({
        let s = s.clone();
        async move { s.connect().await }
    });
    until("the hello", || sfu.joins.load(Ordering::SeqCst) == 1).await;
    let left = {
        let generation = s.current().unwrap();
        let much = "x".repeat(1 << 20);
        while generation.send(&s.waits, much.clone()).await.is_ok() {}
        Arc::downgrade(&generation)
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.shutdown().await;
    assert!(joining.await.unwrap().is_err());
    until("the join's end", || left.strong_count() == 0).await;
}

/// The address of a network that is gone cannot be bound to: a rejoin goes
/// by the one there is.
#[tokio::test(flavor = "multi_thread")]
async fn each_join_takes_the_address_there_is() {
    let Ok(now) = olc_rtc::ice::default_ipv4() else {
        return; // A machine without a network.
    };
    for (named, want) in [(None, now), (Some(LOOPBACK), LOOPBACK)] {
        let (sfu, url) = Sfu::start().await;
        sfu.mute.store(true, Ordering::SeqCst);
        let (mut s, _events) = session(&url);
        Arc::get_mut(&mut s).unwrap().host_ip = named;
        let joining = tokio::spawn({
            let s = s.clone();
            async move { s.connect().await }
        });
        until("the hello", || sfu.joins.load(Ordering::SeqCst) == 1).await;
        assert_eq!(s.current().unwrap().host_ip, want);
        s.shutdown().await;
        assert!(joining.await.unwrap().is_err());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_server_is_a_media_timeout() {
    let (sfu, url) = Sfu::start().await;
    sfu.mute.store(true, Ordering::SeqCst);
    let (mut s, _events) = session(&url);
    Arc::get_mut(&mut s).unwrap().waits.media = Duration::from_millis(500);
    let err = s.connect().await.unwrap_err();
    assert_eq!(err.to_string(), "subscriber media timeout");
}

#[tokio::test]
async fn what_is_missing_is_named_and_nothing_else() {
    for (change, want) in [
        (0, "goolom media server URL required"),
        (1, "goolom room ID required"),
        (2, "goolom peer ID required"),
    ] {
        let (s, _events) = session("ws://127.0.0.1:1/made-up-secret");
        {
            let mut c = lock(&s.credentials);
            match change {
                0 => c.url = Zeroizing::default(),
                1 => c.room_id = Zeroizing::default(),
                _ => c.peer_id = Zeroizing::default(),
            }
        }
        assert_eq!(s.connect().await.unwrap_err().to_string(), want);
    }
    let (s, _events) = session("made-up-secret");
    let err = s.connect().await.unwrap_err().to_string();
    assert!(!err.contains("secret"), "{err}");
    let join = Join {
        via_provider: true,
        room: "made-up-secret",
        token: "made-up-secret",
        extra: &BTreeMap::new(),
        provider_base: None,
        name: "n",
        host_ip: None,
        max_joins: 0,
    };
    assert!(!format!("{join:?} {s:?}").contains("secret"));
}

/// The relay goes by the guest's reports ([`tune`]). Nothing here can tell how
/// it takes them, so this holds the setting alone.
#[test]
fn reports_go_as_pion_sends_them() {
    let config = format!("{:?}", tune(RtcConfig::new()));
    assert!(config.contains("pion_rtcp: true"), "{config}");
}
