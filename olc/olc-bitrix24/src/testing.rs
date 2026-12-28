// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! A loopback fake of the portal and the load balancer (`guest_test.go`'s
//! and `bitrix24_test.go`'s): it keeps every request and answers each step
//! from a queue whose last answer repeats. One request per connection, over
//! plain HTTP/1.1. Every value is the Go tests' own, made up.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::auth::{FakeClock, Refresh};

pub(crate) const PORTAL: &str = "acme.bitrix24.ru";
pub(crate) const ALIAS: &str = "abcd1234";
pub(crate) const ROOM: &str = "acme.bitrix24.ru/abcd1234";
pub(crate) const CHAT: &str = "9301357";
pub(crate) const CONFERENCE: &str = "86420975";
pub(crate) const SESS: &str = "0123456789abcdef0123456789abcdef";
pub(crate) const CSRF: &str = "fedcba9876543210fedcba9876543210";
pub(crate) const CALL_TOKEN: &str = "eyJhbGciOiJIUzI1NiJ9.eyJjYWxsIjoxfQ.Y2FsbC1zaWc";
pub(crate) const GUEST_TOKEN: &str = "eyJhbGciOiJIUzI1NiJ9.eyJndWVzdCI6MX0.Z3Vlc3Qtc2ln";
pub(crate) const ROOM_DATA: &str = "cm9vbS1kYXRhLWV4YW1wbGU";
pub(crate) const MEDIA_URL: &str = "wss://media.example.test/rtc";
pub(crate) const HASH: &str = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";
pub(crate) const CALL_UUID: &str = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";

pub(crate) const PAGE: &str = "<!doctype html><script>\nBX.message({\"bitrix_sessid\":\"0123456789abcdef0123456789abcdef\"});\nnew BX.Call.Application({conferenceId: '86420975', chatId: '9301357', alias: 'abcd1234'});\n</script>";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Step {
    Page,
    Register,
    Call,
    Balancer,
}

/// What one step answers.
#[derive(Debug, Clone, Default)]
pub(crate) struct Answer {
    /// 0 is 200.
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
    pub(crate) headers: Vec<(String, String)>,
    /// Sends the start of the body and then nothing.
    pub(crate) stall: bool,
    /// Sends the body in this many pieces, a pause before each.
    pub(crate) drip: usize,
    /// Sends half of the body and closes the connection.
    pub(crate) cut: bool,
}

impl Answer {
    pub(crate) fn new(status: u16, body: impl AsRef<[u8]>) -> Self {
        Self {
            status,
            body: body.as_ref().to_vec(),
            ..Self::default()
        }
    }

    pub(crate) fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

/// A conference with a host in its call.
pub(crate) fn good(step: Step) -> Answer {
    match step {
        Step::Page => Answer::new(200, PAGE).header("Set-Cookie", "PORTAL_SID=p1; Path=/"),
        Step::Register => Answer::new(
            200,
            format!(r#"{{"result":{{"userToken":"{GUEST_TOKEN}"}}}}"#),
        )
        .header("Set-Cookie", &format!("BITRIX_CALL_HASH={HASH}; Path=/")),
        Step::Call => Answer::new(
            200,
            format!(
                r#"{{"status":"success","data":{{"success":true,"call":{{"UUID":"{CALL_UUID}"}},"callToken":"{CALL_TOKEN}"}},"errors":[]}}"#
            ),
        ),
        Step::Balancer => Answer::new(
            200,
            format!(r#"{{"result":{{"roomData":"{ROOM_DATA}","mediaServerUrl":"{MEDIA_URL}"}}}}"#),
        ),
    }
}

/// A request as the server read it.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub(crate) step: Step,
    pub(crate) method: String,
    /// The path and the query.
    pub(crate) target: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
    pub(crate) from: SocketAddr,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Default)]
struct State {
    seen: Vec<Seen>,
    answers: HashMap<Step, Vec<Answer>>,
}

/// The server. It stops when dropped.
pub(crate) struct Fake {
    pub(crate) base: String,
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn step_of(path: &str) -> Step {
    if path.starts_with("/video/") {
        Step::Page
    } else if path == "/rest/call.user.register.json" {
        Step::Register
    } else if path.starts_with("/bitrix/services/main/ajax.php") {
        Step::Call
    } else {
        assert!(path.starts_with("/v2/join"), "an unknown path {path}");
        Step::Balancer
    }
}

async fn read_request(s: &mut TcpStream, from: SocketAddr) -> Option<Seen> {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        let n = s.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        got.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8(got[..head_end].to_vec()).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = got[head_end + 4..].to_vec();
    while body.len() < len {
        let n = s.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&buf[..n]);
    }
    let path = target.split('?').next().unwrap_or("");
    Some(Seen {
        step: step_of(path),
        method,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
        target,
        from,
    })
}

async fn write_answer(s: &mut TcpStream, a: &Answer) {
    let status = if a.status == 0 { 200 } else { a.status };
    let mut head = format!("HTTP/1.1 {status} Status\r\n");
    for (n, v) in &a.headers {
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        a.body.len()
    ));
    let _ = s.write_all(head.as_bytes()).await;
    if a.stall {
        let _ = s.write_all(&a.body[..20.min(a.body.len())]).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    } else if a.cut {
        let _ = s.write_all(&a.body[..a.body.len() / 2]).await;
    } else if let Some(piece_len) = a.body.len().checked_div(a.drip) {
        for piece in a.body.chunks(piece_len + 1) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = s.write_all(piece).await;
        }
    } else {
        let _ = s.write_all(&a.body).await;
    }
    let _ = s.shutdown().await;
}

impl Fake {
    pub(crate) async fn start() -> Self {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", ln.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State::default()));
        for step in [Step::Page, Step::Register, Step::Call, Step::Balancer] {
            state.lock().unwrap().answers.insert(step, vec![good(step)]);
        }
        let shared = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut s, from)) = ln.accept().await {
                let shared = shared.clone();
                tokio::spawn(async move {
                    let Some(seen) = read_request(&mut s, from).await else {
                        return;
                    };
                    let answer = {
                        let mut st = shared.lock().unwrap();
                        let queue = st.answers.get_mut(&seen.step).unwrap();
                        let a = if queue.len() > 1 {
                            queue.remove(0)
                        } else {
                            queue[0].clone()
                        };
                        st.seen.push(seen);
                        a
                    };
                    write_answer(&mut s, &answer).await;
                });
            }
        });
        Self { base, state, task }
    }

    pub(crate) fn queue(&self, step: Step, answers: Vec<Answer>) {
        self.state.lock().unwrap().answers.insert(step, answers);
    }

    pub(crate) fn requests(&self) -> Vec<Seen> {
        self.state.lock().unwrap().seen.clone()
    }

    pub(crate) fn of(&self, step: Step) -> Vec<Seen> {
        let mut all = self.requests();
        all.retain(|s| s.step == step);
        all
    }

    /// Page, register, tryJoinCall and balancer requests so far.
    pub(crate) fn counts(&self) -> [usize; 4] {
        [Step::Page, Step::Register, Step::Call, Step::Balancer].map(|s| self.of(s).len())
    }

    /// A guest of [`ROOM`] against this fake, whose waits take no time.
    pub(crate) fn guest(&self, name: &str) -> Refresh {
        self.guest_of(ROOM, name).0
    }

    pub(crate) fn guest_of(&self, room: &str, name: &str) -> (Refresh, Arc<Mutex<FakeClock>>) {
        let clock = Arc::new(Mutex::new(FakeClock::default()));
        let mut r = Refresh::new(room, name, || "Guest".to_owned())
            .unwrap()
            .with_endpoints(&self.base, &format!("{}/v2/join", self.base));
        r.clock = Some(clock.clone());
        (r, clock)
    }
}

pub(crate) async fn bounded<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .expect("the test did not end")
}

/// A vector file of the Go engine at the pin.
pub(crate) fn engine_vectors(name: &str) -> serde_json::Value {
    let path = olc_interop::engine_vectors_dir()
        .join("bitrix24")
        .join(name);
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&raw).unwrap()
}

/// The address the silent front listens at, beside a fake at 127.0.0.1.
pub(crate) const FRONT: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 3));

/// Where the silent front stops.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mute {
    /// It takes the hello and says nothing.
    Hello,
    /// It ends the handshake, takes the request and says nothing.
    Request,
}

/// An address of a fake's host that forwards its first `forwards`
/// connections to the fake at `port`, then goes silent where `mute` says
/// (Linux). Gives how many it left unanswered.
#[cfg(target_os = "linux")]
pub(crate) async fn front(
    port: u16,
    forwards: usize,
    mute: Mute,
) -> Arc<std::sync::atomic::AtomicUsize> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let ln = TcpListener::bind((FRONT, port)).await.unwrap();
    let silent = Arc::new(AtomicUsize::new(0));
    let count = silent.clone();
    tokio::spawn(async move {
        let mut taken = 0;
        let mut held = Vec::new();
        while let Ok((mut s, _)) = ln.accept().await {
            if s.read_exact(&mut [0]).await.is_err() {
                continue;
            }
            if taken < forwards {
                taken += 1;
                tokio::spawn(async move {
                    let mut to = tokio::net::TcpStream::connect(("127.0.0.1", port))
                        .await
                        .unwrap();
                    s.write_all(b"k").await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut to).await;
                });
            } else {
                if mute == Mute::Request && s.write_all(b"k").await.is_err() {
                    continue;
                }
                count.fetch_add(1, Ordering::AcqRel);
                held.push(s);
            }
        }
    });
    silent
}
