// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The engine the client runs over (`transport.Transport` over an
//! `engine.Session`): the interop hub's pipe, or a carrier. The client sees
//! one surface, Go's: send and receive on the data and datagram lanes,
//! readiness, reconnect, and the peer binding (`PeerIdentity`,
//! `PeerReadyTransport`) a carrier has and the pipe does not.
//!
//! A vp8channel link ([`Vp8Link`], over an engine that carries video:
//! interop-p2p, MTS Link, VK Calls) adds a control plane of its own
//! (`transport.ControlPlane`): the client runs a lane on each plane
//! ([`Link::set_planes`]).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use olc_net::link::{DataSink, DatagramSink, LinkEvent, OpenedFuture, SinkFuture};
use tokio::sync::mpsc;

use crate::carrier::{BuiltIn, CarrierError, CarrierJoin, JoinError, VideoCarriers};
use crate::config::{
    is_loopback_http_base, Config, ConfigError, ENGINE_BITRIX24, ENGINE_DION, ENGINE_INTEROP_P2P,
    ENGINE_INTEROP_PIPE, ENGINE_JITSI, ENGINE_MTSLINK, ENGINE_MYTEAM, ENGINE_SALUTEJAZZ,
    ENGINE_TELEMOST, ENGINE_VKCALLS, PROVIDER_BITRIX24, PROVIDER_JITSI, PROVIDER_KTALK,
    PROVIDER_SALUTEJAZZ, TRANSPORT_VP8CHANNEL,
};
use crate::lane::Lane;
use crate::pipe::PipeLink;
use crate::plane::PlaneLane;
use crate::vp8link::Vp8Link;

/// How long the bring-up waits for the room to hold a peer
/// (`peerWaitTimeout`, link.go).
pub const PEER_WAIT_TIMEOUT: Duration = Duration::from_secs(15);

/// Why the link did not come up.
#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    /// The interop pipe's.
    #[error(transparent)]
    Pipe(#[from] crate::pipe::LinkError),
    /// SaluteJazz's.
    #[error(transparent)]
    SaluteJazz(#[from] olc_salutejazz::Error),
    /// Jitsi's: the join. The text holds no room name.
    #[error(transparent)]
    Jitsi(#[from] olc_jitsi::join::JoinError),
    /// Kontur Talk's: the guest session. The text holds neither the space,
    /// the room, the conference nor the token.
    #[error(transparent)]
    Ktalk(#[from] olc_ktalk::auth::AuthError),
    /// Bitrix24's. The text holds neither the portal, the conference, a
    /// token nor the media server.
    #[error(transparent)]
    Bitrix24(#[from] olc_bitrix24::Error),
    /// The settings.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// interop-p2p's.
    #[error(transparent)]
    P2p(#[from] crate::p2p::P2pError),
    /// The host's address for ICE.
    #[error("ice host address: {0}")]
    HostIp(io::Error),
    /// A carrier's engine that is not part of this build.
    #[error("engine {0:?} is not built into this client")]
    NotBuilt(String),
    /// A carrier's engine (MTS Link, VK Calls) did not come up.
    #[error("{engine}: {source}")]
    Carrier {
        /// The engine.
        engine: String,
        /// The carrier crate's error.
        #[source]
        source: CarrierError,
    },
}

/// One engine link.
#[derive(Debug, Clone)]
pub enum Link {
    /// The interop hub.
    Pipe(Arc<PipeLink>),
    /// The SaluteJazz carrier.
    SaluteJazz(Arc<olc_salutejazz::Link>),
    /// The Jitsi carrier: datachannel over the bridge.
    Jitsi(Arc<olc_jitsi::link::Link>),
    /// The Bitrix24 carrier: datachannel over its media server.
    Bitrix24(Arc<olc_bitrix24::Link>),
    /// vp8channel over an engine that carries video.
    Vp8(Arc<Vp8Link>),
}

/// The Jitsi link's settings: the room from the provider's link
/// (`https://host/room`) or, for an engine joined directly, the host as the
/// URL and the room in `engine_extra` (plan D13; `config_base` and `ws_url`
/// there are the tests' fakes').
fn jitsi_config(cfg: &Config) -> Result<olc_jitsi::link::LinkConfig, LinkError> {
    let (host, room) = if cfg.provider == PROVIDER_JITSI {
        olc_jitsi::room::parse_room_url(&cfg.url)
            .map_err(|e| LinkError::Jitsi(olc_jitsi::join::JoinError(e.to_string())))?
    } else {
        let room = cfg
            .engine_extra
            .get(olc_jitsi::room::CREDENTIAL_KEY_ROOM)
            .map_or("", |r| r.trim());
        (
            olc_jitsi::nick::normalise_host(&cfg.url).to_owned(),
            room.to_owned(),
        )
    };
    if host.is_empty() {
        return Err(LinkError::Jitsi(olc_jitsi::join::JoinError(
            "jitsi: a host is required".into(),
        )));
    }
    if room.is_empty() {
        return Err(LinkError::Jitsi(olc_jitsi::join::JoinError(
            "jitsi: a room is required".into(),
        )));
    }
    let mut nick = olc_jitsi::nick::sanitise_nick(&cfg.participant_name());
    if nick.is_empty() {
        nick = "olcrtc".to_owned();
    }
    // Go's join budget for a first join is the caller's; a minute here.
    let mut join = olc_jitsi::join::JoinConfig::new(&host, &room, &nick, Duration::from_secs(60));
    join.config_base = cfg.engine_extra.get("config_base").cloned();
    join.ws_url = cfg.engine_extra.get("ws_url").cloned();
    Ok(olc_jitsi::link::LinkConfig {
        join,
        host_ip: cfg.host_ip()?,
        relay_only: cfg.relay_only()?,
        frame: olc_jitsi::seq::FrameMode::Plain,
        refresh: None,
    })
}

/// Kontur Talk's link settings: a guest is issued from the room's link, and
/// the join takes its conference as the room and its signalling URL as the
/// `signal`; every rejoin asks the service for a new guest
/// ([`olc_ktalk::auth::Refresh`]). The MUC nick is the guest's name
/// sanitised, as for Jitsi. `provider_base` and `engine_extra.ws_url`
/// (tests only) point the calls and the WebSocket at a fake.
async fn ktalk_config(cfg: &Config) -> Result<olc_jitsi::link::LinkConfig, LinkError> {
    let name = cfg.participant_name();
    let base = cfg.checked_provider_base()?;
    let issuer = Arc::new(olc_ktalk::auth::Refresh::new(&cfg.url, &name, base)?);
    let creds = issuer.issue().await?;
    let mut nick = olc_jitsi::nick::sanitise_nick(&name);
    if nick.is_empty() {
        nick = "olcrtc".to_owned();
    }
    let mut join = olc_jitsi::join::JoinConfig::new(
        &creds.host,
        &creds.conference,
        &nick,
        Duration::from_secs(60),
    );
    join.signal = Some(creds.signal.to_string());
    join.quiet = true;
    join.ws_url = cfg.engine_extra.get("ws_url").cloned();
    let frame = olc_jitsi::seq::FrameMode::from_credential(olc_ktalk::auth::FRAME)
        .map_err(|e| LinkError::Jitsi(olc_jitsi::join::JoinError(e.to_string())))?;
    let refresh: olc_jitsi::reissue::Refresh = Arc::new(move || {
        let issuer = issuer.clone();
        Box::pin(async move {
            let c = issuer.issue().await.map_err(|e| e.to_string())?;
            Ok(olc_jitsi::signal::Credentials {
                host: zeroize::Zeroizing::new(c.host.to_string()),
                room: zeroize::Zeroizing::new(c.conference.to_string()),
                signal: zeroize::Zeroizing::new(c.signal.to_string()),
                frame: olc_ktalk::auth::FRAME.to_owned(),
            })
        })
    });
    Ok(olc_jitsi::link::LinkConfig {
        join,
        host_ip: cfg.host_ip()?,
        relay_only: cfg.relay_only()?,
        frame,
        refresh: Some(refresh),
    })
}

/// Bitrix24's link settings: one guest for the tunnel, which asks the portal
/// and the load balancer again at every join. `provider_base` and
/// `engine_extra.ws_url` (tests only, loopback only) point the calls and the
/// media server's socket at a fake.
fn bitrix24_config(cfg: &Config) -> Result<olc_bitrix24::Config, LinkError> {
    let base = cfg.checked_provider_base()?;
    let ws_url = cfg.engine_extra.get("ws_url");
    if let Some(url) = ws_url {
        let loopback = url
            .strip_prefix("ws://")
            .is_some_and(|rest| is_loopback_http_base(&format!("http://{rest}")));
        if !loopback {
            return Err(ConfigError::WsUrl.into());
        }
    }
    let name = cfg.participant_name();
    let mut guest = olc_bitrix24::Refresh::new(&cfg.url, &name, crate::names::generate)
        .map_err(olc_bitrix24::Error::Refresh)?;
    if cfg.probe {
        guest = guest.probe();
    }
    if let Some(base) = base {
        let base = base.trim_end_matches('/');
        guest = guest.with_endpoints(base, &format!("{base}/v2/join"));
    }
    let known = guest.known();
    let mut settings = olc_bitrix24::Config::new(olc_bitrix24::refresher(guest));
    settings.known = known;
    settings.host_ip = cfg.host_ip()?;
    settings.relay_only = cfg.relay_only()?;
    settings.ws_url = ws_url.cloned();
    Ok(settings)
}

impl DataSink for Lane {
    fn push<'a>(&'a self, record: &'a mut [u8]) -> SinkFuture<'a> {
        Box::pin(async move {
            Lane::push(self, record).await;
        })
    }

    fn push_opened<'a>(&'a self, record: &'a mut [u8]) -> OpenedFuture<'a> {
        Box::pin(Lane::push(self, record))
    }

    fn verify_opened<'a>(&'a self, record: &'a mut [u8]) -> OpenedFuture<'a> {
        Box::pin(async move { Lane::verify(self, record) })
    }
}

/// One engine's join in memory of its own, given back once the room is
/// joined.
///
/// The joins are long and have little in common. As parts of one future each
/// would take, on the stack at every step and in the session's task for as
/// long as it runs, what the largest of them needs.
#[inline(never)]
fn by_itself<'a, J>(
    join: impl FnOnce() -> J,
) -> Pin<Box<dyn Future<Output = Result<Link, LinkError>> + Send + 'a>>
where
    J: Future<Output = Result<Link, LinkError>> + Send + 'a,
{
    Box::pin(join())
}

/// SaluteJazz's join, with the room's credentials issued first where its
/// provider is named.
async fn salutejazz(cfg: &Config, events: mpsc::Sender<LinkEvent>) -> Result<Link, LinkError> {
    let (url, password, room_id, refresh) = if cfg.provider == PROVIDER_SALUTEJAZZ {
        let base = cfg
            .preconnect_base
            .clone()
            .unwrap_or_else(|| olc_salutejazz::auth::API_BASE.to_owned());
        let c = olc_salutejazz::auth::issue(&base, &cfg.url).await?;
        // Go's provider hook: the preconnect again before each rejoin.
        let room_ref = cfg.url.clone();
        let refresh: olc_salutejazz::Refresh =
            Arc::new(move || -> olc_salutejazz::RefreshFuture {
                let room_ref = room_ref.clone();
                let base = base.clone();
                Box::pin(async move {
                    olc_salutejazz::auth::issue(&base, &room_ref)
                        .await
                        .map_err(|e| {
                            olc_salutejazz::Error::Other(format!(
                                "engineconn: provider refresh: {e}"
                            ))
                        })
                })
            });
        (c.url, c.token, c.room_id, Some(refresh))
    } else {
        (
            cfg.url.clone(),
            cfg.token.clone(),
            cfg.room_id.clone(),
            None,
        )
    };
    let jazz = olc_salutejazz::Config {
        url,
        room_id,
        password,
        name: cfg.participant_name(),
        host_ip: cfg.host_ip()?,
        relay_only: cfg.relay_only()?,
        max_joins: cfg.max_joins,
        refresh,
    };
    Ok(Link::SaluteJazz(
        olc_salutejazz::Link::connect(jazz, events).await?,
    ))
}

impl Link {
    /// Joins the room `cfg` names with the engine it names.
    ///
    /// # Errors
    /// The engine's.
    pub async fn connect(cfg: &Config, events: mpsc::Sender<LinkEvent>) -> Result<Link, LinkError> {
        Self::connect_with(cfg, events, &BuiltIn).await
    }

    /// [`Link::connect`] with the video carriers' engines made by
    /// `carriers` (a test's fakes).
    ///
    /// # Errors
    /// The engine's.
    pub async fn connect_with(
        cfg: &Config,
        events: mpsc::Sender<LinkEvent>,
        carriers: &dyn VideoCarriers,
    ) -> Result<Link, LinkError> {
        let engine = cfg.engine_name()?;
        let vp8 = cfg.transport == TRANSPORT_VP8CHANNEL;
        // An engine with a video track runs vp8channel and nothing else,
        // and vp8channel needs one: refused before any dial.
        if vp8 != Config::engine_carries_video(engine) {
            return Err(ConfigError::Engine(engine.to_owned()).into());
        }
        match engine {
            ENGINE_INTEROP_P2P => {
                let join = move || async move {
                    let host = match cfg.host_ip()? {
                        Some(ip) => ip,
                        None => olc_rtc::ice::default_ipv4().map_err(LinkError::HostIp)?,
                    };
                    let joined = crate::p2p_engine::connect(&cfg.url, host).await?;
                    Ok(Link::Vp8(Vp8Link::start(cfg, joined, events)))
                };
                by_itself(join).await
            }
            ENGINE_MTSLINK | ENGINE_VKCALLS | ENGINE_MYTEAM | ENGINE_DION | ENGINE_TELEMOST => {
                let join = move || async move {
                    let join = CarrierJoin::from_config(cfg, engine)?;
                    let joined = carriers.join(join).await.map_err(|e| match e {
                        JoinError::NotBuilt(engine) => LinkError::NotBuilt(engine),
                        JoinError::Carrier(source) => LinkError::Carrier {
                            engine: engine.to_owned(),
                            source,
                        },
                    })?;
                    Ok(Link::Vp8(Vp8Link::start(cfg, joined, events)))
                };
                by_itself(join).await
            }
            ENGINE_INTEROP_PIPE => {
                let join = move || async move {
                    Ok(Link::Pipe(PipeLink::connect(&cfg.url, events).await?))
                };
                by_itself(join).await
            }
            ENGINE_SALUTEJAZZ => by_itself(move || salutejazz(cfg, events)).await,
            ENGINE_JITSI => {
                let join = move || async move {
                    let settings = if cfg.provider == PROVIDER_KTALK {
                        ktalk_config(cfg).await?
                    } else {
                        jitsi_config(cfg)?
                    };
                    Ok(Link::Jitsi(
                        olc_jitsi::link::Link::connect(settings, events).await?,
                    ))
                };
                by_itself(join).await
            }
            // Under its provider alone: there are no direct credentials to
            // join with.
            ENGINE_BITRIX24 if cfg.provider == PROVIDER_BITRIX24 => {
                let join = move || async move {
                    Ok(Link::Bitrix24(
                        olc_bitrix24::Link::connect(bitrix24_config(cfg)?, events).await?,
                    ))
                };
                by_itself(join).await
            }
            other => Err(ConfigError::Engine(other.to_owned()).into()),
        }
    }

    /// Waits until the peer has settled in the room, so the first hello
    /// reaches a peer whose session is in place; the caller bounds it. The
    /// pipe: [`PipeLink::wait_peer_settled`]; SaluteJazz:
    /// `olc_salutejazz::Link`'s, from the room's roster and its own data
    /// path, with no fixed delay; vp8channel: over interop-p2p the peer
    /// connection up for the pipe's settle time, over a carrier the peer's
    /// frames seen ([`Vp8Link::wait_peer_settled`]).
    pub async fn wait_peer_settled(&self) {
        match self {
            Link::Pipe(p) => p.wait_peer_settled().await,
            Link::SaluteJazz(j) => j.wait_peer_settled().await,
            Link::Jitsi(j) => j.wait_peer_settled().await,
            Link::Bitrix24(b) => b.wait_peer_settled().await,
            Link::Vp8(v) => v.wait_peer_settled().await,
        }
    }

    /// Where reliable messages go (a link without a control plane).
    pub fn set_data(&self, lane: Option<Arc<Lane>>) {
        match self {
            Link::Pipe(p) => p.set_data(lane),
            Link::SaluteJazz(j) => j.set_data(lane.map(|l| l as Arc<dyn DataSink>)),
            Link::Jitsi(j) => j.set_data(lane.map(|l| l as Arc<dyn DataSink>)),
            Link::Bitrix24(b) => b.set_data(lane.map(|l| l as Arc<dyn DataSink>)),
            Link::Vp8(_) => {}
        }
    }

    /// The vp8channel link, which has a control plane
    /// (`runtime.IsControlPlane`).
    #[must_use]
    pub fn vp8(&self) -> Option<&Arc<Vp8Link>> {
        match self {
            Link::Vp8(v) => Some(v),
            _ => None,
        }
    }

    /// Where each plane's records go (a link with a control plane).
    pub fn set_planes(&self, data: Option<Arc<PlaneLane>>, control: Option<Arc<PlaneLane>>) {
        if let Link::Vp8(v) = self {
            v.set_data(data.map(|l| l as Arc<dyn DataSink>));
            v.set_control(control.map(|l| l as Arc<dyn DataSink>));
        }
    }

    /// Where datagrams go.
    pub fn set_datagram(&self, sink: Option<DatagramSink>) {
        match self {
            Link::Pipe(p) => p.set_datagram(sink),
            Link::SaluteJazz(j) => j.set_datagram(sink),
            Link::Jitsi(j) => j.set_datagram(sink),
            Link::Bitrix24(b) => b.set_datagram(sink),
            Link::Vp8(v) => v.set_datagram(sink),
        }
    }

    /// `PeerSeen`.
    #[must_use]
    pub fn peer_seen(&self) -> bool {
        match self {
            Link::Pipe(p) => p.peer_seen(),
            Link::SaluteJazz(j) => j.peer_seen(),
            Link::Jitsi(j) => j.peer_seen(),
            Link::Bitrix24(b) => b.peer_seen(),
            Link::Vp8(v) => v.peer_seen(),
        }
    }

    /// `CanSend`.
    #[must_use]
    pub fn can_send(&self) -> bool {
        match self {
            Link::Pipe(p) => p.can_send(),
            Link::SaluteJazz(j) => j.can_send(),
            Link::Jitsi(j) => j.can_send(),
            Link::Bitrix24(b) => b.can_send(),
            Link::Vp8(v) => v.can_send(),
        }
    }

    /// Waits up to `limit` for [`Link::can_send`].
    pub async fn wait_ready(&self, limit: Duration) -> bool {
        match self {
            Link::Pipe(p) => p.wait_ready(limit).await,
            Link::SaluteJazz(j) => j.wait_ready(limit).await,
            Link::Jitsi(j) => j.wait_ready(limit).await,
            Link::Bitrix24(b) => b.wait_ready(limit).await,
            Link::Vp8(v) => v.wait_ready(limit, false).await,
        }
    }

    /// `Send`.
    ///
    /// # Errors
    /// The engine's.
    pub async fn send(&self, payload: &[u8]) -> io::Result<()> {
        match self {
            Link::Pipe(p) => p.send(payload).await,
            Link::SaluteJazz(j) => j.send(payload).await,
            Link::Jitsi(j) => j.send(payload).await,
            Link::Bitrix24(b) => b.send(payload).await,
            Link::Vp8(v) => v.send(payload).await,
        }
    }

    /// `SendDatagram`.
    ///
    /// # Errors
    /// The engine's.
    pub async fn send_datagram(&self, payload: &[u8]) -> io::Result<()> {
        match self {
            Link::Pipe(p) => p.send_datagram(payload).await,
            Link::SaluteJazz(j) => j.send_datagram(payload).await,
            Link::Jitsi(j) => j.send_datagram(payload).await,
            Link::Bitrix24(b) => b.send_datagram(payload).await,
            Link::Vp8(v) => v.send_datagram(payload),
        }
    }

    /// `confirmPeer`: binds sends to the server the welcome named. The pipe
    /// has no binding (its hub has one peer per room), so it takes none.
    ///
    /// # Errors
    /// `confirm peer: ...`.
    pub async fn confirm_peer(&self, peer_id: &str) -> io::Result<()> {
        if peer_id.is_empty() {
            return Ok(());
        }
        match self {
            Link::Pipe(_) => Ok(()),
            Link::SaluteJazz(j) => j
                .confirm_peer(peer_id)
                .await
                .map_err(|e| io::Error::other(format!("confirm peer: {e}"))),
            Link::Jitsi(j) => j
                .confirm_peer(peer_id)
                .await
                .map_err(|e| io::Error::other(format!("confirm peer: {e}"))),
            Link::Bitrix24(b) => b
                .confirm_peer(peer_id)
                .await
                .map_err(|e| io::Error::other(format!("confirm peer: {e}"))),
            Link::Vp8(v) => v
                .confirm_peer(peer_id)
                .map_err(|e| io::Error::other(format!("confirm peer: {e}"))),
        }
    }

    /// `tunnelcore.ResetPeer`: forgets the binding.
    pub fn reset_peer(&self) {
        match self {
            Link::SaluteJazz(j) => j.reset_peer(),
            Link::Jitsi(j) => j.reset_peer(),
            Link::Bitrix24(b) => b.reset_peer(),
            Link::Vp8(v) => v.reset_peer(),
            Link::Pipe(_) => {}
        }
    }

    /// `waitForPeer`.
    ///
    /// # Errors
    /// `wait for peer: ...`.
    pub async fn wait_for_peer(&self) -> io::Result<()> {
        match self {
            Link::Pipe(_) => Ok(()),
            Link::SaluteJazz(j) => j
                .wait_for_peer(PEER_WAIT_TIMEOUT)
                .await
                .map_err(|e| io::Error::other(format!("wait for peer: {e}"))),
            Link::Jitsi(j) => j
                .wait_for_peer(PEER_WAIT_TIMEOUT)
                .await
                .map_err(|e| io::Error::other(format!("wait for peer: {e}"))),
            Link::Bitrix24(b) => b
                .wait_for_peer(PEER_WAIT_TIMEOUT)
                .await
                .map_err(|e| io::Error::other(format!("wait for peer: {e}"))),
            Link::Vp8(v) => v
                .wait_for_peer(PEER_WAIT_TIMEOUT)
                .await
                .map_err(|e| io::Error::other(format!("wait for peer: {e}"))),
        }
    }

    /// Asks the engine to join again.
    pub fn reconnect(&self, reason: &str) {
        match self {
            Link::Pipe(p) => p.reconnect(reason),
            Link::SaluteJazz(j) => j.reconnect(reason),
            Link::Jitsi(j) => j.reconnect(reason),
            Link::Bitrix24(b) => b.reconnect(reason),
            Link::Vp8(v) => v.reconnect(reason),
        }
    }

    /// Leaves the room.
    pub async fn close(&self) {
        match self {
            Link::Pipe(p) => p.close().await,
            Link::SaluteJazz(j) => j.close().await,
            Link::Jitsi(j) => j.close().await,
            Link::Bitrix24(b) => b.close().await,
            Link::Vp8(v) => v.close().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use olc_vp8channel::channel::Carrier;
    use olc_vp8channel::engine::{
        EngineEvent, EngineFuture, FrameHandler, Joined, KeyframeHandler, VideoEngine, EVENT_QUEUE,
    };
    use olc_vp8channel::transport::Stream;

    use super::*;
    use crate::carrier::JoinFuture;

    async fn pick(json: &str) -> Result<Link, LinkError> {
        let cfg = Config::from_json(json.as_bytes()).unwrap();
        let (tx, _rx) = mpsc::channel(4);
        Link::connect(&cfg, tx).await
    }

    /// The session's task has room for this call for as long as it runs, and
    /// a joined room needs nothing of it.
    #[test]
    fn a_session_does_not_hold_what_a_join_needs() {
        let room = br#"{"url":"https://meet.example/room","key":"k","provider":"jitsi"}"#;
        let cfg = Config::from_json(room).unwrap();
        let (tx, _rx) = mpsc::channel(4);
        let held = std::mem::size_of_val(&Link::connect(&cfg, tx));
        assert!(held <= 512, "{held} bytes");
    }

    /// vp8channel rides a video track: interop-p2p, MTS Link and VK Calls
    /// have one and carry nothing else
    /// (`TestMTSLinkCarriesVP8ChannelAlone`, `gate/mtslink_test.go:15`); a
    /// mismatch is refused before any dial, and before any carrier is
    /// asked.
    #[tokio::test]
    async fn the_transport_and_the_engine_go_together() {
        crate::testing::bounded_for(Duration::from_secs(5), async {
            let carriers = Fakes::default();
            for json in [
                r#"{"url":"tcp://127.0.0.1:9/r","key":"k","transport":"vp8channel"}"#,
                r#"{"url":"tcp://127.0.0.1:9/r","key":"k","transport":"vp8channel","engine":"salutejazz"}"#,
                r#"{"url":"tcp://127.0.0.1:9/r","key":"k","engine":"interop-p2p"}"#,
                r#"{"url":"https://my.mts-link.ru/j/1/2","key":"k","provider":"mtslink"}"#,
                r#"{"url":"https://my.mts-link.ru/j/1/2","key":"k","transport":"datachannel","engine":"mtslink"}"#,
                r#"{"url":"https://vk.com/call/join/x","key":"k","provider":"vkcalls"}"#,
                r#"{"url":"https://vk.com/call/join/x","key":"k","transport":"datachannel","engine":"vkcalls"}"#,
                r#"{"url":"https://calls.myteam.mail.ru/join/x","key":"k","provider":"myteam"}"#,
                r#"{"url":"https://calls.myteam.mail.ru/join/x","key":"k","transport":"datachannel","engine":"myteam"}"#,
                r#"{"url":"https://dion.vc/event/abc-def-ghi","key":"k","provider":"dion"}"#,
                r#"{"url":"https://dion.vc/event/abc-def-ghi","key":"k","transport":"datachannel","engine":"dion"}"#,
                r#"{"url":"https://telemost.yandex.ru/j/1234","key":"k","provider":"telemost"}"#,
                r#"{"url":"1234","key":"k","transport":"datachannel","engine":"telemost"}"#,
                r#"{"url":"https://meet.example/room","key":"k","transport":"vp8channel","provider":"jitsi"}"#,
                r#"{"url":"acme.bitrix24.ru/abcd1234","key":"k","transport":"vp8channel","provider":"bitrix24"}"#,
                // No direct credentials: a media room is gone within seconds,
                // so the engine runs under its provider alone.
                r#"{"url":"acme.bitrix24.ru/abcd1234","key":"k","engine":"bitrix24"}"#,
                r#"{"url":"https://meet.example/room","key":"k","transport":"vp8channel","engine":"jitsi"}"#,
            ] {
                let cfg = Config::from_json(json.as_bytes()).unwrap();
                let (tx, _rx) = mpsc::channel(4);
                let Err(err) = Link::connect_with(&cfg, tx, &carriers).await else {
                    panic!("{json} connected");
                };
                assert!(
                    matches!(err, LinkError::Config(ConfigError::Engine(_))),
                    "{json}: {err}"
                );
            }
            assert!(carriers.asked().is_empty(), "a refused pair reached a carrier");
        })
        .await;
    }

    /// PJ5: the Jitsi engine takes a room link or, joined directly, a host
    /// and a room in its credentials; neither names the room in the error.
    #[tokio::test]
    async fn the_jitsi_link_wants_a_host_and_a_room_before_any_dial() {
        crate::testing::bounded_for(Duration::from_secs(5), async {
            for (json, want) in [
                (r#"{"url":"https://meet.example","key":"k","provider":"jitsi"}"#, "invalid room URL"),
                (r#"{"url":"","key":"k","provider":"jitsi"}"#, "room ID required"),
                (r#"{"url":"meet.example","key":"k","engine":"jitsi"}"#, "a room is required"),
                (r#"{"url":"","key":"k","engine":"jitsi","engine_extra":{"room":"secret-room"}}"#, "a host is required"),
            ] {
                let Err(err) = pick(json).await else {
                    panic!("{json} connected");
                };
                let text = err.to_string();
                assert!(matches!(err, LinkError::Jitsi(_)), "{json}: {text}");
                assert!(text.contains(want), "{json}: {text}");
                assert!(!text.contains("secret-room"), "{text}");
            }
        })
        .await;
    }

    const TALK_LINK: &str = "https://acme.ktalk.ru/abcdefghijkl";
    const TALK_TOKEN: &str = "tok-0123456789abcdef";
    const TALK_CONFERENCE: &str =
        "abcdefghijkl_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A service's guest calls on loopback (plain HTTP), each answered by
    /// `answer` from its request line: what each line was, in order.
    async fn http_stub(answer: fn(&str) -> String) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", ln.local_addr().unwrap());
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let head_end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let head = String::from_utf8_lossy(&got[..head_end]).into_owned();
                    let want: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .map(str::to_owned)
                        })
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    while got.len() < head_end + want {
                        match s.read(&mut buf).await {
                            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let line = head.lines().next().unwrap_or("").to_owned();
                    let body = answer(&line);
                    log.lock().unwrap().push(line);
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(reply.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (base, seen)
    }

    /// The Talk service's three guest calls.
    async fn talk_stub() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        http_stub(|line| {
            if line.starts_with("GET /api/context") {
                "{}".to_owned()
            } else if line.starts_with("POST /api/authorize/session") {
                format!(r#"{{"token":"{TALK_TOKEN}"}}"#)
            } else {
                format!(r#"{{"allowAnonymous":true,"conferenceId":"{TALK_CONFERENCE}"}}"#)
            }
        })
        .await
    }

    /// A Bitrix24 portal's three calls and the load balancer's join.
    async fn bitrix_stub() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        http_stub(|line| {
            if line.starts_with("GET /video/") {
                "conferenceId: '8800880', chatId: '7700770', alias: 'abcd1234', \
                 bitrix_sessid: '0123456789abcdef'"
                    .to_owned()
            } else if line.starts_with("POST /rest/") {
                r#"{"result":{"userToken":"made.user.token"}}"#.to_owned()
            } else if line.starts_with("POST /bitrix/") {
                r#"{"status":"success","data":{"success":true,"call":{"UUID":"made-up-call"},"callToken":"made.call.token"}}"#
                    .to_owned()
            } else {
                r#"{"result":{"roomData":"made-up-room-data","mediaServerUrl":"wss://media.example.test/rtc"}}"#
                    .to_owned()
            }
        })
        .await
    }

    /// A Talk link asks the service for a guest (context, session, room, in
    /// that order), then joins with the signalling URL: a fake WebSocket on
    /// a closed port ends the join, and the error holds none of the
    /// secrets.
    #[tokio::test]
    async fn a_ktalk_link_issues_then_joins_with_the_signal() {
        crate::testing::bounded_for(Duration::from_secs(20), async {
            let (base, seen) = talk_stub().await;
            let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = closed.local_addr().unwrap().port();
            drop(closed);
            let json = format!(
                r#"{{"url":"{TALK_LINK}","key":"k","provider":"ktalk","transport":"datachannel","ice_local_ip":"127.0.0.1","provider_base":"{base}","engine_extra":{{"ws_url":"ws://127.0.0.1:{port}/jitsi/xmpp-websocket"}}}}"#
            );
            let Err(err) = pick(&json).await else {
                panic!("a join on a closed port connected");
            };
            assert!(matches!(err, LinkError::Jitsi(_)), "{err:?}");
            let lines = seen.lock().unwrap().clone();
            assert_eq!(lines.len(), 3, "{lines:?}");
            assert!(lines[0].starts_with("GET /api/context"), "{}", lines[0]);
            assert!(
                lines[1].starts_with("POST /api/authorize/session"),
                "{}",
                lines[1]
            );
            assert!(
                lines[2].starts_with("GET /api/rooms/abcdefghijkl "),
                "{}",
                lines[2]
            );
            for shown in [err.to_string(), format!("{err:?}")] {
                for secret in ["acme", "abcdefghijkl", TALK_TOKEN, TALK_CONFERENCE] {
                    assert!(!shown.contains(secret), "{shown}");
                }
            }
        })
        .await;
    }

    /// The Talk settings carry the credentials' frame mode, a refresh for
    /// the rejoin, the conference as the room and the signal, quiet; their
    /// `Debug` shows none of it.
    #[tokio::test]
    async fn the_ktalk_settings_carry_the_signal_the_frame_and_a_refresh() {
        crate::testing::bounded_for(Duration::from_secs(20), async {
            let (base, seen) = talk_stub().await;
            let cfg = Config::from_json(
                format!(
                    r#"{{"url":"{TALK_LINK}","key":"k","provider":"ktalk","ice_local_ip":"127.0.0.1","provider_base":"{base}"}}"#
                )
                .as_bytes(),
            )
            .unwrap();
            let settings = ktalk_config(&cfg).await.unwrap();
            assert_eq!(settings.frame, olc_jitsi::seq::FrameMode::Sequenced);
            assert!(settings.join.quiet);
            assert_eq!(settings.join.room, TALK_CONFERENCE);
            assert_eq!(settings.join.host, "acme.ktalk.ru");
            let signal = settings.join.signal.clone().unwrap();
            assert!(signal.ends_with(&format!("?sessionToken={TALK_TOKEN}")), "{signal}");
            let refresh = settings.refresh.clone().expect("a refresh");
            let again = refresh().await.unwrap();
            assert_eq!(*again.room, TALK_CONFERENCE);
            assert_eq!(*again.signal, signal);
            assert_eq!(again.frame, "seq1");
            assert_eq!(seen.lock().unwrap().len(), 6, "a refresh is a new guest");
            let shown = format!("{settings:?} {:?}", settings.join);
            for secret in ["acme", "abcdefghijkl", TALK_TOKEN, TALK_CONFERENCE] {
                assert!(!shown.contains(secret), "{shown}");
            }
        })
        .await;
    }

    /// `TestTheGuestPathAndTheSignallingShareOneBrowser`: the guest calls
    /// and the WebSocket claim one Firefox, in one language.
    #[test]
    fn the_guest_calls_and_the_signalling_share_one_browser() {
        assert_eq!(
            olc_ktalk::identity::USER_AGENT,
            olc_jitsi::configjs::BROWSER_USER_AGENT
        );
        assert_eq!(
            olc_ktalk::identity::ACCEPT_LANGUAGE,
            olc_net::ws::ACCEPT_LANGUAGE
        );
    }

    /// A conference link asks the portal for a guest (page, register, join,
    /// balancer), then dials the media server the fake's `ws_url` names, on a
    /// closed port: the join ends and the error names nothing.
    #[tokio::test]
    async fn a_bitrix24_link_issues_then_dials_the_media_server() {
        crate::testing::bounded_for(Duration::from_secs(20), async {
            let (base, seen) = bitrix_stub().await;
            let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = closed.local_addr().unwrap().port();
            drop(closed);
            let json = format!(
                r#"{{"url":"https://acme.bitrix24.ru/video/abcd1234","key":"k","provider":"bitrix24","ice_local_ip":"127.0.0.1","provider_base":"{base}","engine_extra":{{"ws_url":"ws://127.0.0.1:{port}/rtc"}}}}"#
            );
            let Err(err) = pick(&json).await else {
                panic!("a join on a closed port connected");
            };
            let text = err.to_string();
            assert!(text.starts_with("bitrix24: dial signalling"), "{err:?}");
            let lines = seen.lock().unwrap().clone();
            let starts = [
                "GET /video/abcd1234 ",
                "POST /rest/call.user.register.json ",
                "POST /bitrix/services/main/ajax.php?action=call.Call.tryJoinCall",
                "POST /v2/join?mustCreate=false ",
            ];
            assert_eq!(lines.len(), starts.len(), "{lines:?}");
            for (line, start) in lines.iter().zip(starts) {
                assert!(line.starts_with(start), "{line}");
            }
            for shown in [text, format!("{err:?}")] {
                for secret in ["acme", "abcd1234", "made-up-room-data", "made.call.token"] {
                    assert!(!shown.contains(secret), "{shown}");
                }
            }
        })
        .await;
    }

    /// The fake's `ws_url` names a loopback `ws://` address and nothing else.
    #[tokio::test]
    async fn a_bitrix24_ws_url_off_loopback_is_refused_before_any_call() {
        crate::testing::bounded_for(Duration::from_secs(10), async {
            let (base, seen) = bitrix_stub().await;
            for bad in [
                "ws://10.0.0.1/rtc",
                "wss://127.0.0.1/rtc",
                "ws://127.0.0.1@acme.bitrix24.ru/rtc",
            ] {
                let json = format!(
                    r#"{{"url":"acme.bitrix24.ru/abcd1234","key":"k","provider":"bitrix24","ice_local_ip":"127.0.0.1","provider_base":"{base}","engine_extra":{{"ws_url":"{bad}"}}}}"#
                );
                let Err(err) = pick(&json).await else {
                    panic!("{bad} connected");
                };
                let text = err.to_string();
                assert!(text.contains("ws_url"), "{err:?}");
                assert!(!text.contains("10.0.0") && !text.contains("acme"), "{text}");
            }
            assert!(seen.lock().unwrap().is_empty());
        })
        .await;
    }

    /// A carrier's engine in memory: VP9 for MTS Link, VP8 for VK Calls.
    struct FakeEngine(Carrier);

    impl Stream for FakeEngine {
        fn write_sample(&self, _sample: &[u8]) -> bool {
            true
        }
    }

    impl VideoEngine for FakeEngine {
        fn carrier(&self) -> Carrier {
            self.0
        }
        fn set_frame_handler(&self, _handler: Option<FrameHandler>) {}
        fn set_keyframe_handler(&self, _handler: Option<KeyframeHandler>) {}
        fn close(&self) -> EngineFuture<'_> {
            Box::pin(async {})
        }
    }

    /// The carriers as a test has them: each join is kept and answered
    /// with a fake engine, or refused.
    #[derive(Default)]
    struct Fakes {
        asked: std::sync::Mutex<Vec<CarrierJoin>>,
        refuse: bool,
        /// The engines' event senders, kept so the channels stay open.
        news: std::sync::Mutex<Vec<mpsc::Sender<EngineEvent>>>,
    }

    impl Fakes {
        fn asked(&self) -> Vec<CarrierJoin> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl VideoCarriers for Fakes {
        fn join(&self, join: CarrierJoin) -> JoinFuture<'_> {
            Box::pin(async move {
                let carrier = if join.engine == ENGINE_MTSLINK {
                    Carrier::Vp9
                } else {
                    Carrier::Vp8
                };
                self.asked.lock().unwrap().push(join);
                if self.refuse {
                    return Err(JoinError::Carrier("the room refused the guest".into()));
                }
                let (tx, events) = mpsc::channel(EVENT_QUEUE);
                self.news.lock().unwrap().push(tx);
                Ok(Joined {
                    engine: Arc::new(FakeEngine(carrier)),
                    events,
                })
            })
        }
    }

    /// vp8channel over a carrier reaches the carrier's join with what the
    /// client side asks (the room as given, `tcp` where the link names no
    /// ICE mode), and the link over its engine rides the engine's codec.
    #[tokio::test]
    async fn vp8channel_over_a_carrier_joins_through_its_crate() {
        crate::testing::bounded_for(Duration::from_secs(5), async {
            for (json, engine, via_provider, carrier) in [
                (
                    r#"{"url":"https://my.mts-link.ru/j/100200300/400500600700","key":"k","transport":"vp8channel","provider":"mtslink"}"#,
                    ENGINE_MTSLINK,
                    true,
                    Carrier::Vp9,
                ),
                (
                    r#"{"url":"https://sfu.example/rtc/room/1/join?joinToken=jt","key":"k","transport":"vp8channel","engine":"mtslink","token":"c=1"}"#,
                    ENGINE_MTSLINK,
                    false,
                    Carrier::Vp9,
                ),
                (
                    r#"{"url":"https://vk.com/call/join/AbCdEf","key":"k","transport":"vp8channel","provider":"vkcalls"}"#,
                    ENGINE_VKCALLS,
                    true,
                    Carrier::Vp8,
                ),
                (
                    r#"{"url":"https://calls.myteam.mail.ru/join/AbCdEf","key":"k","transport":"vp8channel","provider":"myteam"}"#,
                    ENGINE_MYTEAM,
                    true,
                    Carrier::Vp8,
                ),
                (
                    r#"{"url":"wss://signal.example/ws?token=t","key":"k","transport":"vp8channel","engine":"vkcalls"}"#,
                    ENGINE_VKCALLS,
                    false,
                    Carrier::Vp8,
                ),
            ] {
                let cfg = Config::from_json(json.as_bytes()).unwrap();
                let carriers = Fakes::default();
                let (tx, _rx) = mpsc::channel(4);
                let link = match Link::connect_with(&cfg, tx, &carriers).await {
                    Ok(link) => link,
                    Err(err) => panic!("{json}: {err}"),
                };
                let asked = carriers.asked();
                assert_eq!(asked.len(), 1, "{json}");
                assert_eq!(asked[0].engine, engine);
                assert_eq!(asked[0].via_provider, via_provider, "{json}");
                assert_eq!(asked[0].room, cfg.url);
                assert_eq!(asked[0].default_ice, "tcp");
                let vp8 = link.vp8().expect("a vp8channel link");
                assert_eq!(vp8.carrier(), carrier, "{json}");
                link.close().await;
            }
        })
        .await;
    }

    /// A DION link rides VP8 over its call's video line: the join gets the
    /// room as given (a bare slug, a link or `dion://`), through the
    /// provider, and the link is a vp8channel one.
    #[tokio::test]
    async fn a_dion_link_rides_vp8() {
        crate::testing::bounded_for(Duration::from_secs(5), async {
            for room in [
                "abc-def-ghi",
                "https://dion.vc/event/abc-def-ghi",
                "dion://abc-def-ghi",
            ] {
                let json = format!(
                    r#"{{"url":"{room}","key":"k","transport":"vp8channel","provider":"dion"}}"#
                );
                let cfg = Config::from_json(json.as_bytes()).unwrap();
                let carriers = Fakes::default();
                let (tx, _rx) = mpsc::channel(4);
                let link = match Link::connect_with(&cfg, tx, &carriers).await {
                    Ok(link) => link,
                    Err(err) => panic!("{room}: {err}"),
                };
                let asked = carriers.asked();
                assert_eq!(asked.len(), 1, "{room}");
                assert_eq!(asked[0].engine, ENGINE_DION);
                assert!(asked[0].via_provider);
                assert_eq!(asked[0].room, room);
                let vp8 = link.vp8().expect("a vp8channel link");
                assert_eq!(vp8.carrier(), Carrier::Vp8, "{room}");
                link.close().await;
            }
        })
        .await;
    }

    /// A carrier's refusal is the link's error under the engine's name: a
    /// fake's, and the built-in VK Calls carrier's own (a guest has no
    /// account token, so its provider refuses before any request).
    #[tokio::test]
    async fn a_carriers_refusal_is_the_links_error() {
        crate::testing::bounded_for(Duration::from_secs(5), async {
            let json = r#"{"url":"https://vk.com/call/join/AbCdEf","key":"k","transport":"vp8channel","provider":"vkcalls"}"#;
            let cfg = Config::from_json(json.as_bytes()).unwrap();
            let carriers = Fakes {
                refuse: true,
                ..Fakes::default()
            };
            let (tx, _rx) = mpsc::channel(4);
            let Err(err) = Link::connect_with(&cfg, tx, &carriers).await else {
                panic!("a refused join connected");
            };
            assert_eq!(err.to_string(), "vkcalls: the room refused the guest");
            assert!(!err.to_string().contains("AbCdEf"));
            let json = r#"{"url":"https://vk.com/call/join/AbCdEf","key":"k","transport":"vp8channel","provider":"vkcalls","token":"account"}"#;
            let Err(err) = pick(json).await else {
                panic!("a refused join connected");
            };
            assert!(
                matches!(&err, LinkError::Carrier { engine, .. } if engine == ENGINE_VKCALLS),
                "{err}"
            );
            assert_eq!(
                err.to_string(),
                "vkcalls: auth provider rejected the request: \
                 vkcalls: account token is not supported for guest issue"
            );
            assert!(!err.to_string().contains("AbCdEf"));
            let json = r#"{"url":"https://calls.myteam.mail.ru/join/AbCdEf","key":"k","transport":"vp8channel","provider":"myteam","token":"account"}"#;
            let Err(err) = pick(json).await else {
                panic!("a refused join connected");
            };
            assert!(
                matches!(&err, LinkError::Carrier { engine, .. } if engine == ENGINE_MYTEAM),
                "{err}"
            );
            assert_eq!(
                err.to_string(),
                "myteam: auth provider rejected the request: \
                 myteam: account token is not supported for guest issue"
            );
            assert!(!err.to_string().contains("AbCdEf"));
        })
        .await;
    }

    /// The pair that goes together reaches the engine: a hub that is not
    /// there is the engine's error, not the settings'.
    #[tokio::test]
    async fn vp8channel_over_interop_p2p_dials_the_hub() {
        crate::testing::bounded_for(Duration::from_secs(5), async {
            let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = ln.local_addr().unwrap().port();
            drop(ln);
            let json = format!(
                r#"{{"url":"tcp://127.0.0.1:{port}/r","key":"k","transport":"vp8channel","engine":"interop-p2p","ice_local_ip":"127.0.0.1"}}"#
            );
            let Err(err) = pick(&json).await else {
                panic!("no hub, no link");
            };
            assert!(matches!(err, LinkError::P2p(_)), "{err}");
        })
        .await;
    }
}
