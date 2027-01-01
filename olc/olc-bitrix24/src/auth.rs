// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The guest's chain (`bitrix24.go`, `guest.go`): the conference page,
//! `call.user.register`, `call.Call.tryJoinCall` and the load balancer's
//! join. A [`Refresh`] is one tunnel: it gives fresh credentials for the
//! first join and every rejoin, and keeps between them the guest hash, which
//! brings it back as the same portal user, and the conference page, which a
//! rejoin does not need to load again. The page is never stored; the hash is,
//! where the app has set a file for it ([`olc_net::guests`]), so that the next
//! start of the program is the same portal user: a conference takes only so
//! many different guests, and a guest registered anew at every start fills its
//! list of people. A tunnel and a check ([`Refresh::probe`]) are two guests,
//! since the media server puts out the first of two sessions of one user.
//!
//! The portal's calls share one cookie jar, a new one for every
//! [`Refresh::issue`]; the load balancer gets none. A redirect is answered,
//! never followed.
//!
//! | request      | host     | needs of the one before             |
//! |--------------|----------|-------------------------------------|
//! | page         | portal   | nothing                             |
//! | register     | portal   | the page's fields and cookies       |
//! | tryJoinCall  | portal   | the user token and the page         |
//! | balancer     | balancer | the user token and the call's token |
//!
//! The calls of one issue share their connections ([`olc_net::session`]);
//! the balancer is dialled as the issue begins.
//!
//! Memory: one request at a time; an answer is
//! read up to [`BODY_LIMIT`] (1 MiB; the conference page, 326 450 bytes and
//! 95 127 with gzip, up to [`PAGE_RAW_LIMIT`], 1 MiB, as it comes and
//! [`PAGE_LIMIT`], 2 MiB, decoded) and dropped once read; an issue's jar holds [`JAR_COOKIES`] cookies of
//! [`COOKIE_LIMIT`] bytes; kept are the hash and the page's four fields, of
//! [`FIELD_LIMIT`] bytes each.

use std::fmt;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use olc_net::cookies;
use olc_net::guests::{self, GuestStore};
use olc_net::http::{HttpError, HttpRequest, HttpResponse};
use olc_net::net::{Known, Route};
use olc_net::session::{Options, Session};
use olc_net::stream::{self, Target};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::guest::{self, GuestPage};
use crate::room::{parse_room, Room};
use crate::{identity, page, slb, withhold};

/// The most bytes of an answer other than the conference page (Go's
/// `bodyLimit` is 4 MiB and truncates silently; here an answer past a limit
/// fails the call, and the limits are a phone extension's).
pub const BODY_LIMIT: usize = 1 << 20;
/// The most bytes of the conference page decoded. Measured on two
/// conferences it is 326 450 bytes, 95 127 with gzip.
pub const PAGE_LIMIT: usize = 2 << 20;
/// The most bytes of the conference page as it comes: a portal may send it
/// uncompressed. It is held with the decoded page while it is decoded.
pub const PAGE_RAW_LIMIT: usize = 1 << 20;
/// The most bytes of one of the page's fields, which are kept between joins.
pub const FIELD_LIMIT: usize = 4096;
/// The most cookies one issue's jar holds.
pub const JAR_COOKIES: usize = 64;
/// The most bytes of one of them, name and value.
pub const COOKIE_LIMIT: usize = 4096;
/// The bound of one TLS handshake: a portal address that takes the hello and
/// says nothing is left for another, before anything of the request has left.
pub const HANDSHAKE_WAIT: Duration = Duration::from_secs(4);
/// The longest a portal call's connection may give no byte. An address can
/// finish the handshake, take the request and say nothing, or pass the first
/// 14 to 24 KB of an answer and then nothing (`tryJoinCall`'s, 14 to 22 KB,
/// grows with the call's roster). Then the same call goes to the next
/// address; an answer that keeps coming is read to its end. It may reach the
/// server twice, which is allowed for this carrier's posted calls alone: a
/// second `register` gives a second guest token and a second `tryJoinCall` or
/// balancer question a second join token, nobody having joined yet, and Go
/// sends them again too. Go has no bound on a silence: it waits its whole
/// `requestTimeout` ([`REQUEST_TIMEOUT`]) and asks no other address.
pub const ANSWER_WAIT: Duration = Duration::from_secs(5);
/// One call's limit, its dials included (`requestTimeout`).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// A guest whose host has not opened the call yet asks again after this
/// (`hostRetry`).
pub const HOST_RETRY: Duration = Duration::from_secs(3);
/// And for this long (`hostWait`).
pub const HOST_WAIT: Duration = Duration::from_secs(60);

static REFUSAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z][A-Za-z_]{0,39}$|^[0-9]{1,3}$").expect("a literal pattern")
});

const STEP_PAGE: &str = "conference page";
const STEP_REGISTER: &str = "register";
const STEP_JOIN: &str = "join call";
const STEP_BALANCER: &str = "load balancer";
const BAD_ANSWER: &str = "answer lacks what the call needs";

/// Why a guest was not issued. The texts are Go's; a cause holds nothing of
/// the room, a token or an answer's body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// `auth.ErrRoomIDRequired`: the link is empty.
    #[error("room ID required")]
    RoomRequired,
    /// `ErrInvalidRoom`.
    #[error("bitrix24: room id is not <portal>/<alias>")]
    InvalidRoom,
    /// `ErrConferenceGone`: the guest page answers 404.
    #[error("bitrix24: conference gone: {0}")]
    ConferenceGone(String),
    /// `ErrNoHost`: no host holds a call in the conference.
    #[error("bitrix24: no host in the call: {0}")]
    NoHost(String),
    /// `ErrUnreachable`: a transport error, a timeout, a redirect, a 5xx,
    /// another refusal or an answer that lacks a field.
    #[error("bitrix24: service unreachable: {0}")]
    Unreachable(String),
}

impl AuthError {
    fn masked(self, secrets: &[Zeroizing<String>]) -> Self {
        let mask = |c: String| withhold::mask_text(&c, secrets);
        match self {
            Self::ConferenceGone(c) => Self::ConferenceGone(mask(c)),
            Self::NoHost(c) => Self::NoHost(mask(c)),
            Self::Unreachable(c) => Self::Unreachable(mask(c)),
            other => other,
        }
    }
}

fn unreachable(step: &str, cause: impl fmt::Display) -> AuthError {
    AuthError::Unreachable(format!("{step}: {cause}"))
}

fn status_cause(step: &str, status: u16) -> String {
    format!("{step}: unexpected status {status}")
}

/// What a join is made with (`auth.Credentials`). Zeroed when dropped; the
/// `Debug` text shows no value.
pub struct Credentials {
    /// The media server's `wss` address.
    pub media_url: Zeroizing<String>,
    /// The join data.
    pub room_data: Zeroizing<String>,
    /// The portal's origin.
    pub origin: Zeroizing<String>,
    /// The room id, `<portal>/<alias>`.
    pub room: Zeroizing<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").finish_non_exhaustive()
    }
}

/// What a tunnel keeps between joins (`guestMemory`).
#[derive(Default)]
struct Memory {
    hash: Zeroizing<String>,
    page: Option<GuestPage>,
}

/// What one issue has in hand while it waits for the host (`guestRun`).
#[derive(Default)]
struct Run {
    page: GuestPage,
    user_token: Zeroizing<String>,
    /// The page or the user token is older than this try, so a refusal may
    /// be theirs.
    stale: bool,
}

/// One issue: its cookie jar and what its errors must not say (`flight`).
#[derive(Default)]
struct Flight {
    /// The issue's connections.
    http: Session,
    jar: Vec<String>,
    secrets: Vec<Zeroizing<String>>,
}

impl Flight {
    fn hide(&mut self, value: &str) {
        if !value.is_empty() && !self.secrets.iter().any(|s| **s == value) {
            self.secrets.push(Zeroizing::new(value.to_owned()));
        }
    }

    fn remember(&mut self, headers: &[(String, String)]) {
        for pair in cookies::from_set_cookie(headers) {
            if pair.len() > COOKIE_LIMIT {
                continue;
            }
            let name = pair.split('=').next().unwrap_or("").to_owned();
            match self
                .jar
                .iter()
                .position(|p| p.split('=').next() == Some(name.as_str()))
            {
                Some(i) => self.jar[i] = pair,
                None if self.jar.len() < JAR_COOKIES => self.jar.push(pair),
                None => {}
            }
        }
    }
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct FakeClock {
    pub(crate) elapsed: Duration,
    pub(crate) waits: Vec<Duration>,
}

/// One tunnel's guest in one conference. `Debug` shows nothing of it.
pub struct Refresh {
    room: Room,
    /// Made once per tunnel, the same at every rejoin.
    name: String,
    /// Scheme and host of the portal's calls, `None` for the room's own.
    portal_base: Option<String>,
    balancer_url: Option<String>,
    memory: Mutex<Memory>,
    /// Where the hash is kept between starts, and under which of the room's
    /// two guests: 0 the tunnel's, 1 a check's.
    store: Option<Arc<GuestStore>>,
    slot: u8,
    /// What the calls have learnt of their hosts' addresses; the session's
    /// socket shares it.
    known: Arc<Known>,
    pub(crate) stall: Duration,
    #[cfg(test)]
    pub(crate) clock: Option<std::sync::Arc<Mutex<FakeClock>>>,
}

impl fmt::Debug for Refresh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Refresh").finish_non_exhaustive()
    }
}

impl Refresh {
    /// A guest for the conference `link` names, under `name` without its
    /// digits; `generate` gives a name when nothing is left of it.
    ///
    /// # Errors
    /// What [`parse_room`] refuses, up front.
    pub fn new(
        link: &str,
        name: &str,
        generate: impl FnOnce() -> String,
    ) -> Result<Refresh, AuthError> {
        Ok(Refresh {
            room: parse_room(link)?,
            name: guest::guest_name(name, generate),
            portal_base: None,
            balancer_url: None,
            memory: Mutex::default(),
            store: guests::guest_store(),
            slot: 0,
            known: Arc::default(),
            stall: page::STALL,
            #[cfg(test)]
            clock: None,
        })
    }

    /// A check's or a ping's guest.
    #[must_use]
    pub fn probe(mut self) -> Refresh {
        self.slot = 1;
        self
    }

    /// The store this guest is kept in, in place of the process's.
    #[must_use]
    pub fn with_store(mut self, store: Arc<GuestStore>) -> Refresh {
        self.store = Some(store);
        self
    }

    /// For a test against a fake service only: `portal_base` replaces the
    /// scheme and host of the portal's calls, never the origin they claim,
    /// and `balancer_url` the load balancer's join URL.
    #[must_use]
    pub fn with_endpoints(mut self, portal_base: &str, balancer_url: &str) -> Refresh {
        self.portal_base = Some(portal_base.trim_end_matches('/').to_owned());
        self.balancer_url = Some(balancer_url.to_owned());
        self
    }

    /// What this guest's calls learn of addresses, for the session's
    /// [`crate::Config`]: one join's knowledge for the next.
    #[must_use]
    pub fn known(&self) -> Arc<Known> {
        self.known.clone()
    }

    /// Fresh credentials (`Provider.Issue`, the guest's path). A host that
    /// has not opened the call yet is waited for here, up to [`HOST_WAIT`],
    /// for the first join and for a rejoin alike; dropping the future ends
    /// the wait.
    ///
    /// # Errors
    /// The calls' own, masked.
    pub async fn issue(&self) -> Result<Credentials, AuthError> {
        let label = self.room.portal.split('.').next().unwrap_or("");
        let mut flight = Flight {
            http: Session::new(),
            jar: Vec::new(),
            secrets: Vec::new(),
        };
        for secret in [&*self.room.portal, label, &*self.room.alias] {
            flight.hide(secret);
        }
        // The balancer is another host, asked last: dialled now.
        let url = self.balancer_url.as_deref().unwrap_or(slb::SLB_JOIN_URL);
        let portal = self.portal(STEP_PAGE, "/");
        if let (Ok(target), Ok(portal)) = (stream::parse_url(url), portal) {
            if stream::host_port(&target) != stream::host_port(&portal) {
                let known = Some(self.known.clone());
                flight.http.warm_route(&target, known, Some(HANDSHAKE_WAIT));
            }
        }
        self.guest(&mut flight).await.map_err(|e| {
            // What was learnt may be what failed it.
            self.known.clear();
            e.masked(&flight.secrets)
        })
    }

    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The store's key of this guest.
    fn store_key(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("bitrix24\n{}\n{}", self.room.id(), self.slot))
    }

    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(c) = &self.clock {
            static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
            return *EPOCH.get_or_init(Instant::now) + c.lock().unwrap().elapsed;
        }
        Instant::now()
    }

    async fn pause(&self, d: Duration) {
        #[cfg(test)]
        if let Some(c) = &self.clock {
            let mut c = c.lock().unwrap();
            c.elapsed += d;
            c.waits.push(d);
            return;
        }
        tokio::time::sleep(d).await;
    }

    /// `guest`: only the steps that can change a "no host" are repeated.
    async fn guest(&self, f: &mut Flight) -> Result<Credentials, AuthError> {
        let mut run = Run::default();
        let mut first = None;
        let mut renewed = false;
        loop {
            let err = match self.attempt(f, &mut run).await {
                Ok(creds) => return Ok(creds),
                Err(e @ AuthError::NoHost(_)) => e,
                Err(e) if run.stale && !renewed => {
                    // What was kept may be what was refused: the whole path
                    // once more. Go passes the first failure over without a
                    // word, and a run that always fails then shows only as a
                    // slow join.
                    olc_net::debug!(
                        "bitrix24: refresh: once more from the page: {}",
                        e.masked(&f.secrets)
                    );
                    self.memory().page = None;
                    run = Run::default();
                    renewed = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let now = self.now();
            let first = *first.get_or_insert(now);
            if now - first + HOST_RETRY > HOST_WAIT {
                // A minute without a host: the next join reads the page
                // again, in case it was the conference that went.
                self.memory().page = None;
                return Err(err);
            }
            self.pause(HOST_RETRY).await;
            run.stale = true;
        }
    }

    /// `guestTry`: asks for the running call and trades it at the load
    /// balancer, entering the conference first if it has not yet.
    async fn attempt(&self, f: &mut Flight, run: &mut Run) -> Result<Credentials, AuthError> {
        if run.user_token.is_empty() {
            self.enter(f, run).await?;
        }
        let call = self.try_join_call(f, &mut run.page).await;
        if matches!(call, Ok(_) | Err(AuthError::NoHost(_))) {
            self.memory().page = Some(run.page.clone());
        }
        let (uuid, call_token) = call?;
        let answer = self
            .balancer(&f.http, &run.user_token, &call_token, &uuid)
            .await?;
        let joined = slb::read_answer(&answer.body);
        let room_data = Zeroizing::new(joined.room_data.unwrap_or_default());
        let media_url = Zeroizing::new(joined.media_url.unwrap_or_default());
        f.hide(&room_data);
        f.hide(&media_url);
        match answer.status {
            404 => return Err(AuthError::NoHost(status_cause(STEP_BALANCER, 404))),
            200 => {}
            s => return Err(AuthError::Unreachable(status_cause(STEP_BALANCER, s))),
        }
        if room_data.is_empty() || !media_url.starts_with("wss://") {
            return Err(unreachable(STEP_BALANCER, BAD_ANSWER));
        }
        Ok(Credentials {
            media_url,
            room_data,
            origin: Zeroizing::new(self.room.origin()),
            room: Zeroizing::new(self.room.id()),
        })
    }

    /// `enter`: gets the user token, on the kept page where there is one.
    async fn enter(&self, f: &mut Flight, run: &mut Run) -> Result<(), AuthError> {
        let kept = self.memory().page.clone();
        if let Some(page) = kept {
            for field in [
                &page.conference_id,
                &page.chat_id,
                &page.alias,
                &page.sessid,
            ] {
                f.hide(field);
            }
            run.page = page;
            run.stale = true;
        } else {
            run.page = self.page(f).await?;
        }
        run.user_token = self.register(f, &run.page, !run.stale).await?;
        Ok(())
    }

    /// The portal URL of `path_query`. The error names no URL.
    fn portal(&self, step: &str, path_query: &str) -> Result<Target, AuthError> {
        let base = self
            .portal_base
            .clone()
            .unwrap_or_else(|| self.room.origin());
        stream::parse_url(&format!("{base}{path_query}"))
            .map_err(|_| unreachable(step, "the URL does not parse"))
    }

    async fn page(&self, f: &mut Flight) -> Result<GuestPage, AuthError> {
        let target = self.portal(STEP_PAGE, &format!("/video/{}", *self.room.alias))?;
        let mut headers = identity::headers(&self.room.origin(), false);
        // As a browser asks: the page is 95 127 bytes so, 326 450 without.
        headers.push(("Accept-Encoding", "gzip".to_owned()));
        if !f.jar.is_empty() {
            headers.push(("Cookie", cookies::header(&f.jar)));
        }
        let pairs: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let got = page::load(&target, &pairs, self.stall, &self.known, &f.http)
            .await
            .map_err(|e| unreachable(STEP_PAGE, e))?;
        f.remember(&got.headers);
        match got.status {
            200 => {}
            404 => return Err(AuthError::ConferenceGone(status_cause(STEP_PAGE, 404))),
            s => return Err(AuthError::Unreachable(status_cause(STEP_PAGE, s))),
        }
        let mut read = guest::read_guest_page(&got.body);
        for field in [
            &read.conference_id,
            &read.chat_id,
            &read.alias,
            &read.sessid,
        ] {
            f.hide(field);
        }
        let fields = [
            &read.conference_id,
            &read.chat_id,
            &read.alias,
            &read.sessid,
        ];
        if read.conference_id.is_empty()
            || read.chat_id.is_empty()
            || read.sessid.is_empty()
            || fields.iter().any(|f| f.len() > FIELD_LIMIT)
        {
            return Err(unreachable(STEP_PAGE, BAD_ANSWER));
        }
        if read.alias.is_empty() {
            read.alias.clone_from(&self.room.alias);
        }
        Ok(read)
    }

    /// One `POST`; `headers` are the identity's and the step's own.
    async fn post(
        &self,
        http: &Session,
        step: &'static str,
        target: &Target,
        headers: &[(&str, String)],
        body: &str,
    ) -> Result<HttpResponse, AuthError> {
        let pairs: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let req = HttpRequest {
            method: "POST",
            host: &target.authority,
            path: &target.path,
            headers: &pairs,
            body: body.as_bytes(),
            max_body: BODY_LIMIT,
            timeout: REQUEST_TIMEOUT,
        };
        let dialling = Mutex::new(None);
        let route = Route {
            known: Some(&self.known),
            dialling: Some(&dialling),
            handshake: Some(HANDSHAKE_WAIT),
            answer: Some(ANSWER_WAIT),
        };
        // These may reach the server twice ([`ANSWER_WAIT`]).
        let how = Options {
            route,
            ..Options::new(step).retried()
        };
        let got = http.fetch(target, &req, how).await;
        if let Some(ip) = *dialling.lock().unwrap_or_else(PoisonError::into_inner) {
            match &got {
                Ok(_) => self.known.good(&stream::host_port(target), ip),
                // The next call goes elsewhere.
                Err(HttpError::Timeout) => self.known.stalled(&stream::host_port(target), ip),
                Err(_) => {}
            }
        }
        got.map_err(|e| match e {
            HttpError::Timeout => unreachable(step, "context deadline exceeded"),
            e => unreachable(step, page::cause(e)),
        })
    }

    /// The user token of a guest: the one the hash names, where there is one.
    /// `fresh`: the page was read just now, so a refusal is not an old page's.
    async fn register(
        &self,
        f: &mut Flight,
        page: &GuestPage,
        fresh: bool,
    ) -> Result<Zeroizing<String>, AuthError> {
        let mut hash = self.memory().hash.clone();
        if hash.is_empty() {
            if let Some(stored) = self.store.as_ref().and_then(|s| s.get(&self.store_key())) {
                hash = stored;
            }
        }
        let mut answer = self.register_as(f, page, &hash).await;
        let mut dropped = false;
        if let Err((error, true)) = &answer {
            if fresh && !hash.is_empty() {
                olc_net::debug!(
                    "bitrix24: register: once more as a new guest: {}",
                    error.clone().masked(&f.secrets)
                );
                f.jar.retain(|pair| {
                    pair.split_once('=').map(|(name, _)| name) != Some(guest::HASH_COOKIE)
                });
                answer = self.register_as(f, page, "").await;
                // The hash goes only once the portal has taken a guest
                // without it: else the refusal was not about the hash.
                dropped = answer.is_ok();
            }
        }
        let (token, given) = answer.map_err(|(error, _)| error)?;
        let kept = given.or_else(|| (!dropped).then_some(hash));
        let kept = kept.unwrap_or_default();
        if let Some(store) = &self.store {
            if !kept.is_empty() {
                store.put(&self.store_key(), &kept);
            } else if dropped {
                store.forget(&self.store_key());
            }
        }
        self.memory().hash = kept;
        Ok(token)
    }

    /// One `call.user.register` with `hash`: the user token and the hash the
    /// portal gives. The error says whether the portal refused, as against a
    /// failure that says nothing about the guest.
    async fn register_as(
        &self,
        f: &mut Flight,
        page: &GuestPage,
        hash: &str,
    ) -> Result<(Zeroizing<String>, Option<Zeroizing<String>>), (AuthError, bool)> {
        #[derive(Default, Deserialize)]
        struct Answer {
            result: Option<Result_>,
        }
        #[derive(Deserialize)]
        struct Result_ {
            #[serde(rename = "userToken")]
            user_token: Option<String>,
        }
        let failed = |e| (e, false);
        f.hide(hash);
        let target = self
            .portal(STEP_REGISTER, guest::REGISTER_PATH)
            .map_err(failed)?;
        let mut headers = identity::headers(&self.room.origin(), true);
        if !f.jar.is_empty() {
            headers.push(("Cookie", cookies::header(&f.jar)));
        }
        let body = Zeroizing::new(guest::register_form(page, hash, &self.name));
        let got = self
            .post(&f.http, STEP_REGISTER, &target, &headers, &body)
            .await
            .map_err(failed)?;
        f.remember(&got.headers);
        if got.status != 200 {
            // 408 and 429 ask for patience, a 5xx is the portal's trouble.
            let refused = (400..500).contains(&got.status) && !matches!(got.status, 408 | 429);
            let cause = status_cause(STEP_REGISTER, got.status);
            return Err((AuthError::Unreachable(cause), refused));
        }
        let answer: Answer = decode(STEP_REGISTER, &got.body).map_err(failed)?;
        let token = Zeroizing::new(answer.result.and_then(|r| r.user_token).unwrap_or_default());
        if token.is_empty() {
            return Err((unreachable(STEP_REGISTER, BAD_ANSWER), true));
        }
        f.hide(&token);
        // `keepHash`.
        let mut given = None;
        for pair in cookies::from_set_cookie(&got.headers) {
            if pair.len() > COOKIE_LIMIT {
                continue;
            }
            if let Some((guest::HASH_COOKIE, value)) = pair.split_once('=') {
                f.hide(value);
                given = Some(Zeroizing::new(value.to_owned()));
            }
        }
        Ok((token, given))
    }

    /// One `tryJoinCall`. An answer that is not the expected JSON is an error
    /// only on a 200: the status says enough otherwise.
    async fn ask_call(
        &self,
        f: &mut Flight,
        chat_id: &str,
        sessid: &str,
    ) -> Result<(CallAnswer, u16), AuthError> {
        let target = self.portal(
            STEP_JOIN,
            &format!("{}?{}", guest::AJAX_PATH, guest::join_query(sessid)),
        )?;
        let mut headers = identity::headers(&self.room.origin(), true);
        headers.push((guest::CSRF_HEADER, sessid.to_owned()));
        if !f.jar.is_empty() {
            headers.push(("Cookie", cookies::header(&f.jar)));
        }
        let body = guest::join_form(chat_id, sessid);
        let got = self
            .post(&f.http, STEP_JOIN, &target, &headers, &body)
            .await?;
        f.remember(&got.headers);
        let answer = match decode(STEP_JOIN, &got.body) {
            Ok(a) => a,
            Err(e) if got.status == 200 => return Err(e),
            Err(_) => CallAnswer::default(),
        };
        Ok((answer, got.status))
    }

    /// `tryJoinCall`: the running call's id and token, asked once more if
    /// the portal renews the CSRF token, which `page` then holds.
    async fn try_join_call(
        &self,
        f: &mut Flight,
        page: &mut GuestPage,
    ) -> Result<(String, Zeroizing<String>), AuthError> {
        let (mut answer, mut status) = self.ask_call(f, &page.chat_id, &page.sessid).await?;
        if let Some(renewed) = answer.renewed_csrf().filter(|c| c.len() <= FIELD_LIMIT) {
            f.hide(&renewed);
            page.sessid = renewed;
            (answer, status) = self.ask_call(f, &page.chat_id, &page.sessid).await?;
        }
        if status != 200 {
            return Err(AuthError::Unreachable(status_cause(STEP_JOIN, status)));
        }
        if answer.status.as_deref() != Some("success") {
            return Err(unreachable(STEP_JOIN, answer.refusal()));
        }
        let data = answer.data.unwrap_or_default();
        if data.success == Some(false) {
            return Err(AuthError::NoHost(format!("{STEP_JOIN}: no call to join")));
        }
        let uuid = data.call.and_then(|c| c.uuid).unwrap_or_default();
        let token = Zeroizing::new(data.call_token.unwrap_or_default());
        if uuid.is_empty() || token.is_empty() {
            return Err(unreachable(STEP_JOIN, BAD_ANSWER));
        }
        f.hide(&token);
        Ok((uuid, token))
    }

    /// `join`: one load balancer join, without cookies.
    async fn balancer(
        &self,
        http: &Session,
        user_token: &str,
        call_token: &str,
        call_uuid: &str,
    ) -> Result<HttpResponse, AuthError> {
        let url = self.balancer_url.as_deref().unwrap_or(slb::SLB_JOIN_URL);
        let target = stream::parse_url(&format!("{url}?mustCreate=false"))
            .map_err(|_| unreachable(STEP_BALANCER, "the URL does not parse"))?;
        let mut headers = identity::headers(&self.room.origin(), false);
        headers.push(("Content-Type", "text/plain;charset=UTF-8".to_owned()));
        for (name, value) in &mut headers {
            if *name == "Sec-Fetch-Site" {
                // The balancer is another site than the portal.
                "cross-site".clone_into(value);
            }
        }
        let body = Zeroizing::new(
            serde_json::to_string(&slb::join_body(
                user_token,
                call_token,
                call_uuid,
                slb::instance_id(),
            ))
            .map_err(|_| unreachable(STEP_BALANCER, "encode"))?,
        );
        self.post(http, STEP_BALANCER, &target, &headers, &body)
            .await
    }
}

/// The answer of `tryJoinCall` (`joinAnswer`).
#[derive(Default, Deserialize)]
struct CallAnswer {
    status: Option<String>,
    data: Option<CallData>,
    errors: Option<Vec<Value>>,
}

#[derive(Default, Deserialize)]
struct CallData {
    success: Option<bool>,
    call: Option<Call>,
    #[serde(rename = "callToken")]
    call_token: Option<String>,
}

#[derive(Deserialize)]
struct Call {
    #[serde(rename = "UUID")]
    uuid: Option<String>,
}

impl CallAnswer {
    /// The portal's word for its refusal: a short name or a number, such as
    /// `user_limit_reached`; anything else is not repeated.
    fn refusal(&self) -> String {
        let Some(first) = self.errors.as_ref().and_then(|e| e.first()) else {
            return "refused".to_owned();
        };
        let code = match first.get("code") {
            Some(Value::String(code)) => code.clone(),
            Some(Value::Number(code)) => code.to_string(),
            _ => String::new(),
        };
        if REFUSAL.is_match(&code) {
            format!("refused: {code}")
        } else {
            "refused: an unknown code".to_owned()
        }
    }

    /// The token a CSRF refusal hands out.
    fn renewed_csrf(&self) -> Option<String> {
        let first = self.errors.as_ref()?.first()?;
        if first.get("code")?.as_str()? != guest::CSRF_REFUSED {
            return None;
        }
        let csrf = first.get("customData")?.get("csrf")?.as_str()?;
        (!csrf.is_empty()).then(|| csrf.to_owned())
    }
}

/// A JSON answer; the cause names the kind of the fault, never the reply.
fn decode<T: for<'de> Deserialize<'de>>(step: &str, body: &[u8]) -> Result<T, AuthError> {
    use serde_json::error::Category;
    serde_json::from_slice(body).map_err(|e| {
        let kind = match e.classify() {
            Category::Eof => "unexpected EOF",
            Category::Syntax => "invalid JSON",
            Category::Data => "unexpected JSON value",
            Category::Io => "read error",
        };
        unreachable(step, format!("decode: {kind}"))
    })
}

#[cfg(test)]
mod jar_tests {
    use super::*;

    fn set(f: &mut Flight, name: &str, len: usize) {
        let value = "v".repeat(len);
        f.remember(&[("Set-Cookie".to_owned(), format!("{name}={value}; Path=/"))]);
    }

    /// The jar holds at most 64 cookies of at most 4096 bytes; one it holds
    /// is still replaced when it is full.
    #[test]
    fn the_jar_is_bounded() {
        let mut f = Flight::default();
        set(&mut f, "big", 4096);
        assert!(f.jar.is_empty());
        for i in 0..100 {
            set(&mut f, &format!("c{i}"), 8);
        }
        assert_eq!(f.jar.len(), 64);
        set(&mut f, "c0", 9);
        assert_eq!(f.jar[0], format!("c0={}", "v".repeat(9)));
        assert_eq!(f.jar.len(), 64);
    }
}
