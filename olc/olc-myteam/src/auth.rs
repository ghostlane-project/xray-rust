// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The VK Teams (Myteam) auth provider: a guest's way from a join link to
//! the signalling endpoint, with no account.
//!
//! [`issue`] walks the steps of the Myteam frontend that a guest's join needs:
//! the guest identity (`rapi/auth/guest`, the invite link's hash is the scope
//! credential), the ICQ/BOS session (`wim/aim/startSession`), the okcalls
//! token (`rapi/okcalls/getAuthToken`), the SDK's anonymous login
//! (`auth.anonymLogin`) and the join by link
//! (`vchat.joinConversationByLink`). Three calls go to the Myteam API
//! (`u.myteam.vmailru.net`, the ICQ/BOS session among them), two to the
//! okcalls SDK's (`calls.okcdn.ru`, the same backend VK Calls uses). The
//! join's answer becomes the [`Credentials`] the engine connects with, and
//! tells a link that names no call. The web client also asks the link's info
//! (`rapi/okcalls/callLinkInfo`); its answer to a guest is a refusal whether
//! the link lives or not, so it is not asked.
//!
//! | request          | host   | needs of the one before |
//! |------------------|--------|-------------------------|
//! | guest            | Myteam | nothing                 |
//! | startSession     | Myteam | the guest's id and token|
//! | getAuthToken     | Myteam | the session's `aimsid`  |
//! | anonymLogin      | okcdn  | the okcalls token       |
//! | join             | okcdn  | the token and the key   |
//!
//! The calls of one sign-in share their connections
//! ([`olc_net::session`]); the okcalls host is dialled as the chain begins.
//! Nothing is kept between calls but the tokens the next call presents, and
//! those are wiped when the chain ends. A reply is bounded by [`REPLY_LIMIT`]
//! before it is read and dropped once decoded; every text taken out of one is
//! bounded before it is copied.
//!
//! The wire constants of the VK_TEAMS profile are the module's: the
//! `application_key`, the `protocolVersion` 6, the `capabilities` 253F, the
//! `clientType` VK_TEAMS, the static client key of the session step. They are
//! what the Myteam web client sends; none of them is a secret.

use std::time::Duration;

use olc_net::agent::Agent;
use olc_net::http::HttpRequest;
use olc_net::session::{Options, Session};
use olc_net::{form, stream};
use serde_json::Value;
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

use crate::gourl;
use crate::signaling::go_json_string;

/// The Myteam API's base (`u.myteam.vmailru.net`'s v150 path).
pub const RAPI_BASE: &str = "https://u.myteam.vmailru.net/api/v150";
/// The okcalls SDK API's base (`fbProdBase`; the same the VK Calls carrier
/// uses).
pub const FB_BASE: &str = "https://calls.okcdn.ru";
/// The time the six steps may take together.
pub const REQUEST_WAIT: Duration = Duration::from_secs(20);
/// The most of a reply read. The replies of the chain are a few kilobytes,
/// and a longer one is an error of the call here.
pub const REPLY_LIMIT: usize = 256 << 10;
/// The longest token, id or session key taken out of a reply.
pub const TOKEN_MAX: usize = 4096;
/// The longest client type, device index or name taken out of a reply.
pub const WORD_MAX: usize = 64;
/// The most URLs kept of one ICE server of the join's answer.
pub const ICE_URLS_MAX: usize = 16;
/// The longest URL, user name or credential kept of an ICE server.
pub const ICE_TEXT_MAX: usize = 512;
/// The longest `ice_servers` text of [`Credentials`]: the STUN and the TURN
/// server, [`ICE_URLS_MAX`] URLs each and the TURN server's user name and
/// credential, every text at [`ICE_TEXT_MAX`] and every byte of it one that
/// JSON writes as six (`\u003c`), and the punctuation.
pub const ICE_JSON_MAX: usize = 6 * (2 * ICE_URLS_MAX + 2) * ICE_TEXT_MAX + 256;
/// How much of the service's own reason an error carries, in bytes.
pub const KIND_MAX: usize = 200;

/// `application_key` of the two fb.do calls: the VK Teams profile's own.
pub const APPLICATION_KEY: &str = "CIAPPDKGDIHBABABA";
/// The `clientType` of the WS query: the Myteam web client's.
pub const CLIENT_TYPE: &str = "VK_TEAMS";
/// The `capabilities` bitmask of the join and of the WS query: the SDK's
/// computed feature mask for the VK_TEAMS profile.
pub const CAPABILITIES: &str = "253F";
/// The `protocolVersion` of the join: 6 is the SDK's
/// `joinFromMultipleDevices` getter.
pub const PROTOCOL_VERSION: &str = "6";
/// The `clientName` of the session step.
pub const CLIENT_NAME: &str = "webVKTeams";
/// The `language` of the session step.
pub const LANGUAGE: &str = "ru-RU";
/// The `sessionTimeout` of the session step: 30 days.
pub const SESSION_TIMEOUT: &str = "2592000";
/// The static public client key the session step's `k` carries; it is inlined
/// in the Myteam page's HTML, not a secret of the call.
pub const AKES_DEV_ID: &str = "ic1zmlWFTdkiTnkL";
/// What a guest with no name is called; the UI's own default word, with 8 hex
/// digits behind it, new on every [`issue`].
pub const GUEST_PREFIX: &str = "Гость-";
/// What the `device_id` inside the login's `session_data` starts with; 16 hex
/// digits follow, new on every [`issue`].
pub const SDK_DEVICE_PREFIX: &str = "olcrtc-";

/// The static caps blobs of the session step, copied from the web client: the
/// server reads the `events` list, and a body it cannot read is refused.
const ASSERT_CAPS: &str = "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000,0946135b4c7f11d18222444553540000,0946135E4C7F11D18222444553540000,AABC2A1AF270424598B36993C6231952,1f99494e76cbc880215d6aeab8e42268,A20C362CD4944B6EA3D1E77642201FD8,B5ED3E51C7AC4137B5926BC686E7A60D,094613504c7f11d18222444553540000,094613514c7f11d18222444553540000,094613564c7f11d18222444553540000,094613503c7f11d18222444553540000";
const INTEREST_CAPS: &str = "8eec67ce70d041009409a7c1602a5c84,094613504c7f11d18222444553540000,094613514c7f11d18222444553540000,094613564c7f11d18222444553540000";
const EVENTS: &str = "myInfo,presence,buddylist,typing,hiddenChat,hist,mchat,sentIM,imState,dataIM,offlineIM,userAddedToBuddyList,service,lifestream,apps,permitDeny,diff,webrtcMsg";
const PRESENCE_FIELDS: &str = "aimId,displayId,friendly,friendlyName,state,userType,statusMsg,statusTime,ssl,mute,counterEnabled,abContactName,abPhoneNumber,abPhones,official,quiet,autoAddition,largeIconId,nick,userState";

/// `schemaVersion`: the credentials' `myteam_schema`.
pub const SCHEMA_VERSION: &str = "1";
/// `KeySchema`.
pub const KEY_SCHEMA: &str = "myteam_schema";
/// `KeyRoomURL`.
pub const KEY_ROOM_URL: &str = "room_url";
/// `KeyICEServers`.
pub const KEY_ICE_SERVERS: &str = "ice_servers";
/// `KeyParticipantID`.
pub const KEY_PARTICIPANT_ID: &str = "participant_id";
/// `KeyPeerIDHint`.
pub const KEY_PEER_ID_HINT: &str = "peer_id_hint";
/// `KeyDeviceIdx`.
pub const KEY_DEVICE_IDX: &str = "device_idx";
/// `KeyClientType`.
pub const KEY_CLIENT_TYPE: &str = "client_type";
/// `KeyP2PForbidden`.
pub const KEY_P2P_FORBIDDEN: &str = "p2p_forbidden";

/// The guest identity step (`rapi/auth/guest`).
pub const STAGE_GUEST: &str = "rapi/auth/guest";
/// The ICQ/BOS session step (`wim/aim/startSession`).
pub const STAGE_START_SESSION: &str = "wim/aim/startSession";
/// The okcalls token step (`rapi/okcalls/getAuthToken`).
pub const STAGE_OKCALLS_TOKEN: &str = "rapi/okcalls/getAuthToken";
/// The SDK's anonymous login (`auth.anonymLogin`).
pub const STAGE_LOGIN: &str = "auth.anonymLogin";
/// The join by link (`vchat.joinConversationByLink`).
pub const STAGE_JOIN: &str = "vchat.joinConversationByLink";

const JSON_TYPE: &str = "application/json";
const FORM_TYPE: &str = "application/x-www-form-urlencoded";
/// The `client_type` the session_data names; the SDK's own.
const SDK_CLIENT_TYPE: &str = "SDK_JS";

/// A Myteam-side answer that is not what the chain needs: the service's own
/// error, or a reply the step cannot use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    /// The step.
    pub stage: &'static str,
    /// The service's `status.code`; 0 for an answer the chain itself found
    /// wanting.
    pub code: i64,
    /// The service's own reason, at most [`KIND_MAX`] bytes of it, or the
    /// chain's own word: `invalid_json`, `missing_sn`, `missing_token`,
    /// `missing_aimsid`, `missing_session_key`,
    /// `missing_endpoint_or_token`.
    pub reason: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.code == 0 {
            write!(f, "myteam: {}: {}", self.stage, self.reason)
        } else if self.reason.is_empty() {
            write!(f, "myteam: {}: api error {}", self.stage, self.code)
        } else {
            write!(
                f,
                "myteam: {}: api error {} ({})",
                self.stage, self.code, self.reason
            )
        }
    }
}

/// The provider's errors. None of them carries the room link, a token, the
/// endpoint or a reply's body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The room names no call: an empty link, or one whose id is empty.
    #[error("myteam: room url required")]
    RoomUrlRequired,
    /// An account token: a guest has none, and one that is given refuses the
    /// issue.
    #[error("myteam: account token is not supported for guest issue")]
    TokenUnsupported,
    /// The join's endpoint is none the chain accepts.
    #[error("myteam: invalid signaling endpoint")]
    InvalidEndpoint,
    /// The endpoint carries a user or a port.
    #[error("myteam: signaling endpoint must not carry userinfo or port")]
    EndpointUserInfo,
    /// The endpoint's token query and the join's token disagree.
    #[error("myteam: endpoint token mismatch")]
    EndpointToken,
    /// The join's answer names no client type.
    #[error("myteam: missing client_type")]
    MissingClientType,
    /// A link `url.Parse` refuses; the Myteam chain takes what the link's id
    /// is and asks nothing of the host, so this is the error surface's word
    /// for a link that is none, as the recruiters' refusals use it.
    #[error("myteam: invalid room url")]
    InvalidRoomUrl,
    /// An ICE server of more URLs than [`ICE_URLS_MAX`] or a text past
    /// [`ICE_TEXT_MAX`].
    #[error("myteam: ice servers")]
    IceServers,
    /// The service's own error.
    #[error("{0}")]
    Api(ApiError),
    /// A status that is not 200.
    #[error("myteam: http {status}")]
    Http {
        /// The step.
        stage: &'static str,
        /// The status.
        status: u16,
    },
    /// A call that got no reply: the reason, without the URL.
    #[error("myteam: do: {cause}")]
    Transport {
        /// The step.
        stage: &'static str,
        /// What failed.
        cause: String,
    },
    /// A text of the step's reply is longer than its bound ([`TOKEN_MAX`],
    /// [`WORD_MAX`]).
    #[error("myteam: {0}: a field of the reply is past its bound")]
    FieldTooLong(&'static str),
}

impl Error {
    fn api(stage: &'static str, reason: &str) -> Self {
        Error::Api(ApiError {
            stage,
            code: 0,
            reason: reason.to_owned(),
        })
    }
}

/// What [`issue`] is asked.
#[derive(Clone, Copy, Default)]
pub struct Request<'a> {
    /// The call's join link: `https://calls.myteam.mail.ru/join/<hash>`,
    /// `https://myteam.mail.ru/webim/vkcalls.html?saas=1&call_id=<hash>` or
    /// the hash alone.
    pub room_url: &'a str,
    /// The guest's name; empty takes [`GUEST_PREFIX`] and 8 hex digits.
    pub name: &'a str,
    /// An account token: a guest has none, and one that is given refuses the
    /// issue.
    pub token: &'a str,
    /// The Myteam API's base; empty is [`RAPI_BASE`]. Only tests set it.
    pub api_base: &'a str,
    /// The okcalls SDK API's base; empty is [`FB_BASE`]. Only tests set it.
    pub fb_base: &'a str,
}

impl std::fmt::Debug for Request<'_> {
    /// The link is the room's whole secret and the token is the guest's:
    /// neither is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("named", &!self.name.is_empty())
            .field("api_base", &self.api_base)
            .field("fb_base", &self.fb_base)
            .finish_non_exhaustive()
    }
}

/// What the engine joins with (`auth.Credentials` under the v1 contract). The
/// secrets of the chain (the id token, the aimsid, the okcalls token, the
/// session key) are not in it.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The signalling endpoint. It carries the join token.
    pub url: String,
    /// The join token.
    pub token: String,
    /// `Extra["room_url"]`: the join link as the chain used it.
    pub room_url: String,
    /// `Extra["ice_servers"]`: the service's STUN and TURN servers as the
    /// JSON text Go writes (keys in byte order; `<`, `>` and `&` escaped).
    /// It carries the TURN credential.
    pub ice_servers: String,
    /// `Extra["participant_id"]`: the guest's identity (`<hex>@guest`).
    pub participant_id: String,
    /// `Extra["peer_id_hint"]`: the endpoint's `peerId`, when it has one.
    pub peer_id_hint: Option<String>,
    /// `Extra["device_idx"]`; empty when the answer had none.
    pub device_idx: String,
    /// `Extra["client_type"]`.
    pub client_type: String,
    /// `Extra["p2p_forbidden"]`: true unless the answer says false.
    pub p2p_forbidden: bool,
}

impl Credentials {
    /// Go's `Extra`: the fields by their keys, in the keys' byte order.
    #[must_use]
    pub fn extra(&self) -> Vec<(&'static str, &str)> {
        let mut out = vec![
            (KEY_CLIENT_TYPE, self.client_type.as_str()),
            (KEY_DEVICE_IDX, self.device_idx.as_str()),
            (KEY_ICE_SERVERS, self.ice_servers.as_str()),
            (
                KEY_P2P_FORBIDDEN,
                if self.p2p_forbidden { "true" } else { "false" },
            ),
            (KEY_PARTICIPANT_ID, self.participant_id.as_str()),
        ];
        if let Some(hint) = &self.peer_id_hint {
            out.push((KEY_PEER_ID_HINT, hint.as_str()));
        }
        out.push((KEY_ROOM_URL, self.room_url.as_str()));
        out.push((KEY_SCHEMA, SCHEMA_VERSION));
        out
    }
}

impl std::fmt::Debug for Credentials {
    /// The endpoint and the token are the join, the ICE servers hold the TURN
    /// credential, the link is the room and the ids name the guest.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("client_type", &self.client_type)
            .field("p2p_forbidden", &self.p2p_forbidden)
            .finish_non_exhaustive()
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        self.url.zeroize();
        self.token.zeroize();
        self.room_url.zeroize();
        self.ice_servers.zeroize();
        self.participant_id.zeroize();
        if let Some(hint) = &mut self.peer_id_hint {
            hint.zeroize();
        }
    }
}

// ---------------------------------------------------------------------------
// The link.

/// The hash the chain takes out of `link`: what stands behind the last
/// `/join/`, what the `call_id` query names, or the link alone for a bare
/// hash. The invite link's hash is the scope credential; the host and the
/// path are the link's own shape and the server enforces the access.
fn extract_hash(link: &str) -> String {
    let link = link.trim();
    if let Some(at) = link.rfind("/join/") {
        return link[at + "/join/".len()..].to_owned();
    }
    if let Some(at) = link.find("call_id=") {
        let value = &link[at + "call_id=".len()..];
        let end = value.find(['&', '#']).unwrap_or(value.len());
        return value[..end].to_owned();
    }
    link.trim_matches(|c| c == '"' || c == '\'').to_owned()
}

// ---------------------------------------------------------------------------
// Replies.

/// `status.code` of a rapi answer, and its `reason`: the code is `None` when
/// the answer carries no status.
fn fault(value: &Value) -> (Option<i64>, String) {
    let status = value.get("status").unwrap_or(&Value::Null);
    let code = status.get("code").and_then(Value::as_i64);
    let reason = status
        .get("reason")
        .and_then(Value::as_str)
        .map_or_else(String::new, |reason| {
            reason.chars().take(KIND_MAX).collect()
        });
    (code, reason)
}

/// A string field of `value`: at most `max` bytes, or the step is refused.
fn field(value: &Value, key: &str, max: usize, stage: &'static str) -> Result<String, Error> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) if text.len() <= max => Ok(text.clone()),
        Some(Value::String(_)) => Err(Error::FieldTooLong(stage)),
        Some(_) => Ok(String::new()),
    }
}

/// The `urls` of an ICE server: one string as it is (an empty one too), or
/// the strings of a list that are not empty, at [`ICE_URLS_MAX`] of them.
fn urls_of(server: &Value) -> Result<Vec<String>, Error> {
    let urls = server.get("urls").unwrap_or(&Value::Null);
    let mut out = Vec::new();
    match urls {
        Value::Null => {}
        Value::String(url) if !url.is_empty() => out.push(url.clone()),
        Value::Array(list) => {
            for url in list {
                let Value::String(url) = url else {
                    continue;
                };
                if url.is_empty() {
                    continue;
                }
                if url.len() > ICE_TEXT_MAX {
                    return Err(Error::IceServers);
                }
                if out.len() == ICE_URLS_MAX {
                    return Err(Error::IceServers);
                }
                out.push(url.clone());
            }
        }
        _ => return Err(Error::IceServers),
    }
    Ok(out)
}

/// The `username` or `credential` of an ICE server: a string of at most
/// [`ICE_TEXT_MAX`] bytes.
fn word_of(server: &Value, key: &str) -> Result<String, Error> {
    match server.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) if text.len() <= ICE_TEXT_MAX => Ok(text.clone()),
        Some(Value::String(_)) => Err(Error::IceServers),
        Some(_) => Ok(String::new()),
    }
}

// ---------------------------------------------------------------------------
// The credentials.

/// The STUN server when it has URLs, then the TURN server with its URLs and,
/// when it names a user, the user name and the credential; as Go's
/// `json.Marshal` writes a list of maps.
fn ice_servers_json(stun: &Value, turn: &Value) -> Result<String, Error> {
    let stun_urls = urls_of(stun)?;
    let turn_urls = urls_of(turn)?;
    let turn_user = word_of(turn, "username")?;
    let turn_credential = word_of(turn, "credential")?;
    let urls = |out: &mut String, urls: &[String]| {
        out.push_str("\"urls\":[");
        for (i, url) in urls.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&go_json_string(url));
        }
        out.push(']');
    };
    let mut out = String::from("[");
    if !stun_urls.is_empty() {
        out.push('{');
        urls(&mut out, &stun_urls);
        out.push('}');
    }
    if !turn_urls.is_empty() || !turn_user.is_empty() {
        if out.len() > 1 {
            out.push(',');
        }
        out.push('{');
        // Go writes a map's keys in byte order: credential, urls, username.
        if !turn_user.is_empty() {
            out.push_str("\"credential\":");
            out.push_str(&go_json_string(&turn_credential));
        }
        if !turn_urls.is_empty() {
            if !turn_user.is_empty() {
                out.push(',');
            }
            urls(&mut out, &turn_urls);
        }
        if !turn_user.is_empty() {
            out.push_str(",\"username\":");
            out.push_str(&go_json_string(&turn_user));
        }
        out.push('}');
    }
    out.push(']');
    Ok(out)
}

/// The v1 checks of a join's answer, in the VK Calls carrier's order.
fn credentials_from_join(
    room_url: &str,
    participant_id: &str,
    join: &Value,
) -> Result<Credentials, Error> {
    let stage = STAGE_JOIN;
    let endpoint = field(join, "endpoint", TOKEN_MAX, stage)?;
    let token = field(join, "token", TOKEN_MAX, stage)?;
    if endpoint.is_empty() || token.is_empty() {
        return Err(Error::api(STAGE_JOIN, "missing_endpoint_or_token"));
    }
    let url = gourl::parse(&endpoint)
        .filter(|url| url.scheme == "wss" && url.host.ends_with(b".okcdn.ru"))
        .ok_or(Error::InvalidEndpoint)?;
    // A port is part of the host, so it was refused above.
    if url.user {
        return Err(Error::EndpointUserInfo);
    }
    let own_token = gourl::query_get(url.raw_query, "token");
    if !own_token.is_empty() && own_token != token.as_bytes() {
        return Err(Error::EndpointToken);
    }
    let client_type = field(join, "client_type", WORD_MAX, stage)?;
    if client_type.is_empty() {
        return Err(Error::MissingClientType);
    }
    let device_idx = match join.get("device_idx") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) if text.len() <= WORD_MAX => text.clone(),
        Some(Value::String(_)) => return Err(Error::FieldTooLong(stage)),
        Some(Value::Number(number)) => number.to_string(),
        Some(_) => String::new(),
    };
    let ice_servers = ice_servers_json(
        join.get("stun_server").unwrap_or(&Value::Null),
        join.get("turn_server").unwrap_or(&Value::Null),
    )?;
    let hint = gourl::query_get(url.raw_query, "peerId");
    Ok(Credentials {
        url: endpoint,
        token,
        room_url: room_url.to_owned(),
        ice_servers,
        participant_id: participant_id.to_owned(),
        // An escape may decode to anything; the hint is told, never used.
        peer_id_hint: (!hint.is_empty()).then(|| String::from_utf8_lossy(&hint).into_owned()),
        device_idx,
        client_type,
        // Absent forbids DIRECT.
        p2p_forbidden: join
            .get("p2p_forbidden")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    })
}

// ---------------------------------------------------------------------------
// The chain.

/// `randomToken`'s spelling: the bytes in lower-case hex.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The calls of one [`issue`]: where they go and when the chain's time is up.
struct Chain<'a> {
    rapi_base: &'a str,
    fb_base: &'a str,
    deadline: Instant,
    http: Session,
}

/// The step as the log names it, and whether it makes a guest, a session or
/// a place in the call: such a request is never sent twice.
fn step_of(stage: &str) -> (&'static str, bool) {
    match stage {
        STAGE_GUEST => ("myteam guest", true),
        STAGE_START_SESSION => ("myteam session", true),
        STAGE_LOGIN => ("myteam login", true),
        STAGE_JOIN => ("myteam join", true),
        _ => ("myteam token", false),
    }
}

impl Chain<'_> {
    /// One call posted: the reply's body when its status is 200.
    async fn post(
        &self,
        stage: &'static str,
        url: &str,
        content_type: &'static str,
        body: &str,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let transport = |cause: String| Error::Transport { stage, cause };
        // The parse error would quote the URL.
        let target = stream::parse_url(url)
            .map_err(|_| transport("the service's URL does not parse".to_owned()))?;
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(transport("timed out".to_owned()));
        }
        // Go's order on the wire: the User-Agent, then the body's type. Only
        // the TCP dial is tried again, and the whole call ends within what
        // is left of the chain's time.
        let req = HttpRequest {
            method: "POST",
            host: &target.authority,
            path: &target.path,
            headers: &[("Content-Type", content_type)],
            body: body.as_bytes(),
            max_body: REPLY_LIMIT,
            timeout: left,
        };
        let (step, once) = step_of(stage);
        let mut how = Options::new(step).retried().agent(Agent::Go);
        how.once = once;
        let mut resp = self
            .http
            .fetch(&target, &req, how)
            .await
            .map_err(|e| transport(e.to_string()))?;
        let body = Zeroizing::new(std::mem::take(&mut resp.body));
        if resp.status != 200 {
            return Err(Error::Http {
                stage,
                status: resp.status,
            });
        }
        Ok(body)
    }

    /// A rapi call: the JSON body, the reply's `status` checked by the step.
    async fn rapi(&self, stage: &'static str, body: Value) -> Result<Value, Error> {
        let url = format!("{}/{}", self.rapi_base, stage);
        let raw = self
            .post(
                stage,
                &url,
                JSON_TYPE,
                &serde_json::to_string(&body).unwrap_or_default(),
            )
            .await?;
        let value: Value =
            serde_json::from_slice(&raw).map_err(|_| Error::api(stage, "invalid_json"))?;
        Ok(value)
    }

    /// An fb.do call: the fields as Go's `url.Values.Encode` writes them.
    async fn fb_call(&self, method: &'static str, pairs: &[(&str, &str)]) -> Result<Value, Error> {
        let mut fields = pairs.to_vec();
        fields.push(("method", method));
        fields.push(("format", "JSON"));
        fields.push(("application_key", APPLICATION_KEY));
        let body = form::encode(&fields);
        let url = format!("{}/fb.do", self.fb_base);
        let raw = self.post(method, &url, FORM_TYPE, &body).await?;
        let value: Value =
            serde_json::from_slice(&raw).map_err(|_| Error::api(method, "invalid_json"))?;
        // A refusal is a 200 with an `error_code`; its `error_msg` is the
        // service's own text and is not read.
        match value.get("error_code").and_then(Value::as_i64) {
            Some(code) if code != 0 => Err(Error::Api(ApiError {
                stage: method,
                code,
                reason: String::new(),
            })),
            _ => Ok(value),
        }
    }
}

/// `Provider.Issue`: runs the guest chain for `req.room_url`.
///
/// # Errors
/// Before any request: [`Error::RoomUrlRequired`] and
/// [`Error::TokenUnsupported`]. Then the first step that fails, by its name;
/// the join's answer is held to the checks of the credentials.
pub async fn issue(req: &Request<'_>) -> Result<Credentials, Error> {
    if req.room_url.is_empty() {
        return Err(Error::RoomUrlRequired);
    }
    if !req.token.is_empty() {
        return Err(Error::TokenUnsupported);
    }
    let hash = extract_hash(req.room_url);
    if hash.is_empty() {
        return Err(Error::RoomUrlRequired);
    }
    let chain = Chain {
        rapi_base: if req.api_base.is_empty() {
            RAPI_BASE
        } else {
            req.api_base
        },
        fb_base: if req.fb_base.is_empty() {
            FB_BASE
        } else {
            req.fb_base
        },
        deadline: Instant::now() + REQUEST_WAIT,
        http: Session::new(),
    };
    // The SDK's host is needed after three calls to the other: dialled now.
    if let Ok(target) = stream::parse_url(&format!("{}/fb.do", chain.fb_base)) {
        chain.http.warm(&target);
    }
    let name = if req.name.is_empty() {
        format!("{}{}", GUEST_PREFIX, hex(&rand::random::<[u8; 4]>()))
    } else {
        req.name.to_owned()
    };
    // The step 1 reqId: a random part and the clock's, as the web client's.
    let req_id = || {
        format!(
            "{}-{}",
            10_000 + rand::random::<u32>() % 90_000,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
        )
    };

    // Step 1: the guest identity. The name and the scopes field are required
    // (40000 without either); the scopes' value is not checked at auth time,
    // the access is enforced later, by the join.
    let body = serde_json::json!({
        "params": {"name": name, "scopes": [format!("calls/{hash}")]},
        "reqId": req_id(),
    });
    let value = chain.rapi(STAGE_GUEST, body).await?;
    let (code, reason) = fault(&value);
    if code != Some(20000) {
        return Err(Error::Api(ApiError {
            stage: STAGE_GUEST,
            code: code.unwrap_or(0),
            reason,
        }));
    }
    let results = value.get("results").unwrap_or(&Value::Null);
    let sn = field(results, "sn", WORD_MAX, STAGE_GUEST)?;
    let id_token = field(results, "token", TOKEN_MAX, STAGE_GUEST)?;
    if sn.is_empty() {
        return Err(Error::api(STAGE_GUEST, "missing_sn"));
    }
    if id_token.is_empty() {
        return Err(Error::api(STAGE_GUEST, "missing_token"));
    }

    // Step 2: the ICQ/BOS session. The body is hand-rolled, browser-exact:
    // only `a` and `userSn` percent-encoded (the `subscriptions` too, as the
    // browser sends it), the commas, quotes and braces literal; a fully
    // percent-encoded body is refused by the server ("Invalid events=").
    let form = [
        format!(
            "ts={}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
        ),
        format!("a={}", form::query_escape(&id_token)),
        format!("userSn={}", form::query_escape(&sn)),
        format!("k={AKES_DEV_ID}"),
        "view=online".to_owned(),
        format!("clientName={CLIENT_NAME}"),
        format!("language={LANGUAGE}"),
        format!("deviceId={}", hex(&rand::random::<[u8; 16]>())),
        format!("sessionTimeout={SESSION_TIMEOUT}"),
        format!("assertCaps={ASSERT_CAPS}"),
        format!("interestCaps={INTEREST_CAPS}"),
        format!(
            "subscriptions={}",
            form::query_escape(r#"[{"type":"status"}]"#)
        ),
        format!("events={EVENTS}"),
        format!("includePresenceFields={PRESENCE_FIELDS}"),
    ]
    .join("&");
    let url = format!("{}/{}", chain.rapi_base, STAGE_START_SESSION);
    let raw = chain
        .post(STAGE_START_SESSION, &url, FORM_TYPE, &form)
        .await?;
    let value: Value = serde_json::from_slice(&raw)
        .map_err(|_| Error::api(STAGE_START_SESSION, "invalid_json"))?;
    let aimsid = match value.get("response").and_then(|r| r.get("data")) {
        Some(data) => field(data, "aimsid", TOKEN_MAX, STAGE_START_SESSION)?,
        None => String::new(),
    };
    if aimsid.is_empty() {
        return Err(Error::api(STAGE_START_SESSION, "missing_aimsid"));
    }

    // Step 3: the okcalls token.
    let body = serde_json::json!({"aimsid": aimsid, "reqId": req_id()});
    let value = chain.rapi(STAGE_OKCALLS_TOKEN, body).await?;
    let ok_token = field(
        value.get("results").unwrap_or(&Value::Null),
        "token",
        TOKEN_MAX,
        STAGE_OKCALLS_TOKEN,
    )?;
    if ok_token.is_empty() {
        return Err(Error::api(STAGE_OKCALLS_TOKEN, "missing_token"));
    }

    // Step 4: the SDK's anonymous login. The session_data is written as Go's
    // `json.Marshal` writes a map: the keys in byte order.
    let sdk_device_id = format!("{}{}", SDK_DEVICE_PREFIX, hex(&rand::random::<[u8; 8]>()));
    let session_data = format!(
        "{{\"auth_token\":{},\"client_type\":{},\"client_version\":1.1,\"device_id\":{},\"version\":3}}",
        go_json_string(&ok_token),
        go_json_string(SDK_CLIENT_TYPE),
        go_json_string(&sdk_device_id),
    );
    let value = chain
        .fb_call(STAGE_LOGIN, &[("session_data", session_data.as_str())])
        .await?;
    let session_key = field(&value, "session_key", TOKEN_MAX, STAGE_LOGIN)?;
    if session_key.is_empty() {
        return Err(Error::api(STAGE_LOGIN, "missing_session_key"));
    }

    // Step 5: the join by link.
    let value = chain
        .fb_call(
            STAGE_JOIN,
            &[
                ("joinLink", hash.as_str()),
                ("isVideo", "false"),
                ("protocolVersion", PROTOCOL_VERSION),
                ("capabilities", CAPABILITIES),
                ("anonymToken", ok_token.as_str()),
                ("session_key", session_key.as_str()),
            ],
        )
        .await?;
    credentials_from_join(req.room_url, &sn, &value)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::testing::{bounded, Reply as Answer, Seen, Stub};

    pub(crate) const TEST_ROOM: &str =
        "https://calls.myteam.mail.ru/join/0FakeMyteamLinkForVectors01";
    pub(crate) const ENDPOINT: &str = "wss://videowebrtc.okcdn.ru/ws2?conversationId=c&peerId=10020030040&token=join-token&externalUserId=001122334455@guest";

    /// The guest identity of the test's chain: the sn the stub answers with.
    pub(crate) const TEST_SN: &str = "001122334455@guest";

    /// The answers of the test's chain, by the step's name.
    pub(crate) fn default_answer(stage: &str) -> String {
        match stage {
            STAGE_GUEST => format!(
                r#"{{"status":{{"code":20000}},"results":{{"sn":"{TEST_SN}","token":"id+token="}}}}"#
            ),
            STAGE_START_SESSION => {
                r#"{"response":{"data":{"aimsid":"001.abc:001122334455@guest"}}}"#.to_owned()
            }
            STAGE_OKCALLS_TOKEN => {
                r#"{"status":{"code":20000},"results":{"token":"uumk-fake-token","apiServer":"https://calls.okcdn.ru"}}"#
                    .to_owned()
            }
            STAGE_LOGIN => {
                r#"{"uid":"100200300400","session_key":"sk","api_server":"https://calls.okcdn.ru/","external_user_id":"001122334455@guest"}"#
                    .to_owned()
            }
            STAGE_JOIN => join_answer(&[]),
            _ => r#"{"status":{"code":40300,"reason":"Method forbidden"}}"#.to_owned(),
        }
    }

    /// The test's join answer with the fields of `set` replaced; a `None`
    /// takes the field out. The values are JSON as written.
    pub(crate) fn join_answer(set: &[(&str, Option<&str>)]) -> String {
        let endpoint = format!("\"{ENDPOINT}\"");
        let mut fields: Vec<(&str, &str)> = vec![
            ("endpoint", &endpoint),
            ("wt_endpoint", r#""wss://videowebrtc.okcdn.ru:23456/wt""#),
            ("token", r#""join-token""#),
            ("id", r#""call-id""#),
            ("device_idx", "7"),
            ("client_type", "\"VK_TEAMS\""),
            ("p2p_forbidden", "false"),
            ("stun_server", r#"{"urls":"stun:stun.example:3478"}"#),
            (
                "turn_server",
                r#"{"urls":["turn:91.231.135.155:19302","turn:91.231.135.179:19302"],"username":"u","credential":"c"}"#,
            ),
        ];
        for (name, value) in set {
            fields.retain(|(field, _)| field != name);
            if let Some(value) = value {
                fields.push((name, value));
            }
        }
        let body: Vec<String> = fields
            .iter()
            .map(|(name, value)| format!("\"{name}\":{value}"))
            .collect();
        format!("{{{}}}", body.join(","))
    }

    /// The value of `name` in a form body, as written.
    pub(crate) fn form_value<'a>(body: &'a [u8], name: &str) -> Option<&'a str> {
        std::str::from_utf8(body).ok()?.split('&').find_map(|pair| {
            pair.split_once('=')
                .filter(|(key, _)| *key == name)
                .map(|(_, value)| value)
        })
    }

    /// The one server the test's chain reaches: the steps it was asked for,
    /// in order, and for a step named in `replies` that status and body in
    /// place of the test's own answer.
    pub(crate) struct FakeMyteam {
        stub: Stub,
        steps: Arc<Mutex<Vec<String>>>,
        replies: Arc<Mutex<HashMap<String, (u16, String)>>>,
    }

    impl FakeMyteam {
        pub(crate) async fn start() -> Self {
            let steps = Arc::new(Mutex::new(Vec::new()));
            let replies: Arc<Mutex<HashMap<String, (u16, String)>>> = Arc::default();
            let answer = |steps: &Arc<Mutex<Vec<String>>>,
                          replies: &Arc<Mutex<HashMap<String, (u16, String)>>>,
                          target: &str,
                          body: &[u8]| {
                let stage = if target == "/fb.do" {
                    form_value(body, "method").unwrap_or("").to_owned()
                } else {
                    target.trim_start_matches('/').to_owned()
                };
                steps.lock().unwrap().push(stage.clone());
                let (status, body) = replies
                    .lock()
                    .unwrap()
                    .get(&stage)
                    .cloned()
                    .unwrap_or_else(|| (200, default_answer(&stage)));
                Answer::new(status, body).header("Content-Type", "application/json")
            };
            let stub = Stub::start({
                let (steps, replies) = (steps.clone(), replies.clone());
                move |seen: &Seen| answer(&steps, &replies, &seen.target, &seen.body)
            })
            .await;
            Self {
                stub,
                steps,
                replies,
            }
        }

        /// Answers `stage` with `status` and `body` from now on.
        pub(crate) fn reply(&self, stage: &str, status: u16, body: &str) {
            self.replies
                .lock()
                .unwrap()
                .insert(stage.to_owned(), (status, body.to_owned()));
        }

        /// Back to the test's own answers.
        pub(crate) fn reset(&self) {
            self.replies.lock().unwrap().clear();
        }

        /// The steps asked so far, taken.
        pub(crate) fn taken(&self) -> Vec<String> {
            std::mem::take(&mut *self.steps.lock().unwrap())
        }

        pub(crate) fn request<'a>(&'a self, room_url: &'a str, name: &'a str) -> Request<'a> {
            Request {
                room_url,
                name,
                api_base: &self.stub.base,
                fb_base: &self.stub.base,
                ..Request::default()
            }
        }

        pub(crate) async fn issue(&self, room_url: &str, name: &str) -> Result<Credentials, Error> {
            bounded(issue(&self.request(room_url, name))).await
        }
    }

    const CHAIN: [&str; 5] = [
        STAGE_GUEST,
        STAGE_START_SESSION,
        STAGE_OKCALLS_TOKEN,
        STAGE_LOGIN,
        STAGE_JOIN,
    ];

    /// The profile constants are the VK_TEAMS profile's.
    #[test]
    fn the_profile_constants_are_the_services() {
        assert_eq!(
            (RAPI_BASE, FB_BASE),
            (
                "https://u.myteam.vmailru.net/api/v150",
                "https://calls.okcdn.ru"
            )
        );
        assert_eq!(
            (APPLICATION_KEY, CLIENT_TYPE, CAPABILITIES, PROTOCOL_VERSION),
            ("CIAPPDKGDIHBABABA", "VK_TEAMS", "253F", "6")
        );
        assert_eq!(
            (CLIENT_NAME, LANGUAGE, SESSION_TIMEOUT, AKES_DEV_ID),
            ("webVKTeams", "ru-RU", "2592000", "ic1zmlWFTdkiTnkL")
        );
        assert_eq!(
            CHAIN,
            [
                "rapi/auth/guest",
                "wim/aim/startSession",
                "rapi/okcalls/getAuthToken",
                "auth.anonymLogin",
                "vchat.joinConversationByLink"
            ]
        );
        assert_eq!(KEY_SCHEMA, "myteam_schema");
        assert_eq!(SCHEMA_VERSION, "1");
    }

    /// The happy path: the five steps in order, the credentials of the join's
    /// answer, and the guest identity the WS carries.
    #[tokio::test]
    async fn issue_happy_path() {
        let mt = FakeMyteam::start().await;
        let creds = mt.issue(TEST_ROOM, "Test").await.unwrap();
        assert_eq!(mt.taken(), CHAIN, "chain order");
        assert_eq!(creds.url, ENDPOINT);
        assert_eq!(creds.token, "join-token");
        assert_eq!(creds.participant_id, TEST_SN);
        assert_eq!(creds.client_type, "VK_TEAMS");
        assert_eq!(creds.device_idx, "7");
        assert!(!creds.p2p_forbidden);
        let extra: HashMap<&str, &str> = creds.extra().into_iter().collect();
        assert_eq!(extra.len(), 8);
        assert_eq!(extra.get(KEY_SCHEMA), Some(&"1"));
        assert_eq!(extra.get(KEY_ROOM_URL), Some(&TEST_ROOM));
        assert_eq!(extra.get(KEY_PEER_ID_HINT), Some(&"10020030040"));
        assert_eq!(extra.get(KEY_P2P_FORBIDDEN), Some(&"false"));
        let ice: serde_json::Value = serde_json::from_str(extra[KEY_ICE_SERVERS]).unwrap();
        let ice = ice.as_array().unwrap();
        assert_eq!(ice.len(), 2, "ice servers");
        let urls = ice[1]["urls"].as_array().unwrap();
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[0], "turn:91.231.135.155:19302");
        assert_eq!(ice[1]["username"], "u");
        assert_eq!(ice[1]["credential"], "c");
        // The chain's own secrets are not in the credentials.
        for (_, value) in creds.extra() {
            for secret in ["id+token=", "uumk-fake-token", "sk"] {
                assert!(!value.contains(secret), "a chain secret in Extra");
            }
        }
        for secret in ["id+token=", "uumk-fake-token", "sk"] {
            assert!(!creds.url.contains(secret) && !creds.token.contains(secret));
        }
    }

    /// The guest step's contract: the name and the scopes field are required
    /// (the service answers 40000 without either), and the chain sends both.
    #[tokio::test]
    async fn the_guest_step_sends_name_and_scopes() {
        let mt = FakeMyteam::start().await;
        // A service that refuses what the real one refuses: 40000 without the
        // name or the scopes field.
        mt.reply(
            STAGE_GUEST,
            200,
            r#"{"status":{"code":40000,"reason":"name and scopes are required"}}"#,
        );
        let got = mt.issue(TEST_ROOM, "").await;
        let Err(Error::Api(api)) = &got else {
            panic!("40000 refusal: {got:?}");
        };
        assert_eq!((api.stage, api.code), (STAGE_GUEST, 40000));
        assert_eq!(
            got.unwrap_err().to_string(),
            "myteam: rapi/auth/guest: api error 40000 (name and scopes are required)"
        );
        assert_eq!(mt.taken(), [STAGE_GUEST]);
        // The chain's own request carries both, as the service asks: the name
        // of its making (the guest prefix and 8 hex digits) and the scopes of
        // the link's hash.
        mt.reset();
        mt.issue(TEST_ROOM, "").await.unwrap();
        let guest = mt
            .stub
            .seen()
            .into_iter()
            .find(|seen| seen.target == format!("/{}", STAGE_GUEST))
            .expect("the chain asked the guest step");
        let body: serde_json::Value = serde_json::from_slice(&guest.body).unwrap();
        let name = body["params"]["name"].as_str().unwrap();
        assert!(name
            .strip_prefix(GUEST_PREFIX)
            .is_some_and(|rest| rest.len() == 8 && rest.bytes().all(|b| b.is_ascii_hexdigit())));
        assert_eq!(
            body["params"]["scopes"],
            serde_json::json!([format!("calls/0FakeMyteamLinkForVectors01")])
        );
        // A named guest goes as named.
        let req = Request {
            name: "Anna",
            ..mt.request(TEST_ROOM, "")
        };
        bounded(issue(&req)).await.unwrap();
        let guest = mt
            .stub
            .seen()
            .into_iter()
            .rfind(|seen| seen.target == format!("/{}", STAGE_GUEST))
            .expect("the chain asked the guest step");
        let body: serde_json::Value = serde_json::from_slice(&guest.body).unwrap();
        assert_eq!(body["params"]["name"], serde_json::json!("Anna"));
    }

    /// One sign-in against a service 50 ms a round trip away: one
    /// connection a host, the second dialled while the first is asked.
    #[tokio::test]
    async fn a_sign_in_keeps_its_connections() {
        let rtt = std::time::Duration::from_millis(50);
        let trips = olc_net::testfront::fewest_trips(7, || async {
            let mt = FakeMyteam::start().await;
            let api = olc_net::testfront::Front::start(&mt.stub.base, rtt).await;
            let fb = olc_net::testfront::Front::start(&mt.stub.base, rtt).await;
            let req = Request {
                api_base: &api.base,
                fb_base: &fb.base,
                ..mt.request(TEST_ROOM, "Test")
            };
            let began = std::time::Instant::now();
            bounded(issue(&req)).await.unwrap();
            let trips = began.elapsed().as_millis() / rtt.as_millis();
            eprintln!("myteam sign-in: {trips} round trips");
            assert_eq!((api.connections(), api.requests()), (1, 3));
            assert_eq!((fb.connections(), fb.requests()), (1, 2));
            trips
        })
        .await;
        assert!((6..=7).contains(&trips), "{trips}");
    }

    /// A link that names no call is told by the join's own answer.
    #[tokio::test]
    async fn a_refused_join_names_the_services_code() {
        let mt = FakeMyteam::start().await;
        mt.reply(
            STAGE_JOIN,
            200,
            r#"{"error_code":960,"error_msg":"no such conversation","error_data":null}"#,
        );
        let got = mt.issue(TEST_ROOM, "").await;
        assert_eq!(
            got.unwrap_err().to_string(),
            "myteam: vchat.joinConversationByLink: api error 960"
        );
        assert_eq!(mt.taken(), CHAIN);
    }

    /// The startSession body's byte shape: the fields in the browser's order,
    /// only `a`, `userSn` and `subscriptions` percent-encoded, the rest
    /// literal; a fully percent-encoded body is what the server refuses.
    #[tokio::test]
    async fn the_start_session_body_is_the_browsers() {
        let mt = FakeMyteam::start().await;
        mt.issue(TEST_ROOM, "").await.unwrap();
        let seen = mt.stub.seen();
        let body = std::str::from_utf8(&seen[1].body).unwrap();
        let pairs: Vec<&str> = body.split('&').collect();
        let keys: Vec<&str> = pairs
            .iter()
            .map(|pair| pair.split_once('=').map_or("", |(k, _)| k))
            .collect();
        assert_eq!(
            keys,
            [
                "ts",
                "a",
                "userSn",
                "k",
                "view",
                "clientName",
                "language",
                "deviceId",
                "sessionTimeout",
                "assertCaps",
                "interestCaps",
                "subscriptions",
                "events",
                "includePresenceFields"
            ]
        );
        // Only these three are escaped; the rest go as the browser sends them.
        let escaped = |name: &str| form_value(&seen[1].body, name).unwrap().contains('%');
        assert!(escaped("a") && escaped("userSn") && escaped("subscriptions"));
        for literal in [
            form_value(&seen[1].body, "assertCaps").unwrap(),
            form_value(&seen[1].body, "interestCaps").unwrap(),
            form_value(&seen[1].body, "events").unwrap(),
            form_value(&seen[1].body, "includePresenceFields").unwrap(),
            form_value(&seen[1].body, "clientName").unwrap(),
        ] {
            assert!(!literal.contains('%'), "the literal field holds an escape");
        }
        // The ids' forms: 32 hex digits for the session's device, the sn of
        // the guest identity escaped into `userSn`.
        let device = form_value(&seen[1].body, "deviceId").unwrap();
        assert_eq!(device.len(), 32);
        assert!(device.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            form_value(&seen[1].body, "userSn").unwrap(),
            "001122334455%40guest"
        );
        assert_eq!(form_value(&seen[1].body, "k"), Some(AKES_DEV_ID));
        assert_eq!(
            form_value(&seen[1].body, "sessionTimeout"),
            Some(SESSION_TIMEOUT)
        );
    }

    /// The join step's wire constants: the protocolVersion 6, the
    /// capabilities 253F, the link's hash, the chain's two tokens.
    #[tokio::test]
    async fn the_join_step_carries_the_profile() {
        let mt = FakeMyteam::start().await;
        mt.issue(TEST_ROOM, "").await.unwrap();
        let seen = mt.stub.seen();
        let join = seen[4].body.as_slice();
        assert_eq!(form_value(join, "method"), Some(STAGE_JOIN));
        assert_eq!(form_value(join, "application_key"), Some(APPLICATION_KEY));
        assert_eq!(form_value(join, "protocolVersion"), Some(PROTOCOL_VERSION));
        assert_eq!(form_value(join, "capabilities"), Some(CAPABILITIES));
        assert_eq!(
            form_value(join, "joinLink"),
            Some("0FakeMyteamLinkForVectors01")
        );
        assert_eq!(form_value(join, "isVideo"), Some("false"));
        assert_eq!(form_value(join, "anonymToken"), Some("uumk-fake-token"));
        assert_eq!(form_value(join, "session_key"), Some("sk"));
        // The login's session_data: the keys in byte order, the client_version
        // a number, the device id of the prefix.
        let login = seen[3].body.as_slice();
        let session_data = form_value(login, "session_data").unwrap();
        let session_data: serde_json::Value =
            serde_json::from_str(&unescape(session_data)).unwrap();
        let object = session_data.as_object().unwrap();
        let keys: Vec<&str> = object.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "auth_token",
                "client_type",
                "client_version",
                "device_id",
                "version"
            ]
        );
        assert_eq!(object["client_type"], serde_json::json!(SDK_CLIENT_TYPE));
        assert_eq!(object["client_version"], serde_json::json!(1.1));
        assert_eq!(object["version"], serde_json::json!(3));
        assert_eq!(object["auth_token"], serde_json::json!("uumk-fake-token"));
        let device = object["device_id"].as_str().unwrap();
        assert!(device
            .strip_prefix(SDK_DEVICE_PREFIX)
            .is_some_and(|rest| rest.len() == 16));
    }

    /// A form value as written: its `%XX` escapes undone, as the form says.
    fn unescape(value: &str) -> String {
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                out.push(u8::from_str_radix(&value[i + 1..i + 3], 16).unwrap());
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out).unwrap()
    }

    /// The room's three shapes and the bare hash: the hash the chain takes is
    /// the same in each.
    #[test]
    fn the_room_shapes_agree_on_the_hash() {
        let hash = "0FakeMyteamLinkForVectors01";
        for room in [
            format!("https://calls.myteam.mail.ru/join/{hash}"),
            format!("https://myteam.mail.ru/webim/vkcalls.html?saas=1&call_id={hash}"),
            format!("https://myteam.mail.ru/webim/vkcalls.html?call_id={hash}&x=1"),
            hash.to_owned(),
            format!("\"{hash}\""),
        ] {
            assert_eq!(extract_hash(&room), hash, "{room}");
        }
        // An empty link names no call.
        assert!(extract_hash("").is_empty());
        assert!(extract_hash("https://calls.myteam.mail.ru/join/").is_empty());
    }

    /// The refusals before any request: the empty room, the account token.
    #[tokio::test]
    async fn the_refusals_come_before_any_request() {
        let mt = FakeMyteam::start().await;
        assert_eq!(mt.issue("", "").await, Err(Error::RoomUrlRequired));
        assert_eq!(
            mt.issue("https://calls.myteam.mail.ru/join/", "").await,
            Err(Error::RoomUrlRequired)
        );
        let with_token = Request {
            token: "acc",
            ..mt.request(TEST_ROOM, "")
        };
        assert_eq!(
            bounded(issue(&with_token)).await,
            Err(Error::TokenUnsupported)
        );
        assert!(mt.taken().is_empty());
    }
}
