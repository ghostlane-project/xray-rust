// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! A loopback HTTP server for the tests: it keeps every request as it was
//! written and answers with what the test's closure returns. One request per
//! connection, as `olc_net` sends them, over plain HTTP/1.1 (an `http://`
//! base). It names only the made-up space `acme`.

use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::vectors::{CONFERENCE, TOKEN};

/// A request as the server read it.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub(crate) method: String,
    /// The path and the query.
    pub(crate) target: String,
    /// The header lines in wire order.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What the server answers.
#[derive(Debug, Clone)]
pub(crate) struct Reply {
    status: u16,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
    hang: bool,
}

impl Reply {
    pub(crate) fn new(status: u16, body: impl AsRef<[u8]>) -> Self {
        Self {
            status,
            body: body.as_ref().to_vec(),
            headers: Vec::new(),
            hang: false,
        }
    }

    /// Never answers: the connection stays open and silent.
    pub(crate) fn hang() -> Self {
        Self {
            hang: true,
            ..Self::new(200, "")
        }
    }

    pub(crate) fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

/// The server. It stops when dropped.
pub(crate) struct Stub {
    /// `http://127.0.0.1:<port>`.
    pub(crate) base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    task: JoinHandle<()>,
}

async fn read_request(s: &mut TcpStream) -> Option<Seen> {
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
    Some(Seen {
        method,
        target,
        headers,
        body,
    })
}

async fn write_reply(s: &mut TcpStream, reply: &Reply) {
    let mut head = format!("HTTP/1.1 {} Status\r\n", reply.status);
    for (n, v) in &reply.headers {
        head.push_str(&format!("{n}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n", reply.body.len()));
    head.push_str("Connection: close\r\n\r\n");
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(&reply.body).await;
    let _ = s.shutdown().await;
}

impl Stub {
    pub(crate) async fn start<F>(answer: F) -> Self
    where
        F: Fn(&Seen) -> Reply + Send + Sync + 'static,
    {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = ln.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let theirs = seen.clone();
        let answer = Arc::new(answer);
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                let (seen, answer) = (theirs.clone(), answer.clone());
                tokio::spawn(async move {
                    let Some(req) = read_request(&mut s).await else {
                        return;
                    };
                    let reply = answer(&req);
                    seen.lock().unwrap().push(req);
                    if reply.hang {
                        std::future::pending::<()>().await;
                    }
                    write_reply(&mut s, &reply).await;
                });
            }
        });
        Self {
            base: format!("http://{host}"),
            seen,
            task,
        }
    }

    /// Every request so far, in order.
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A loopback port nothing listens on.
pub(crate) async fn closed_port() -> u16 {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    ln.local_addr().unwrap().port()
}

/// `f`, or a failed test when it has not ended in 20 s.
pub(crate) async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .expect("the call did not end in 20 s")
}

/// The service's fake: an answer per call (context, session, room), which a
/// test may change. The context answer sets the cookie `sid=<n>`, `n` the
/// count of context calls so far.
pub(crate) struct Fake {
    pub(crate) stub: Stub,
    answers: Arc<Mutex<[(u16, String); 3]>>,
}

impl Fake {
    pub(crate) async fn start() -> Self {
        let answers = Arc::new(Mutex::new([
            (200, "{}".to_owned()),
            (200, format!(r#"{{"token":"{TOKEN}"}}"#)),
            (
                200,
                format!(r#"{{"allowAnonymous":true,"conferenceId":"{CONFERENCE}"}}"#),
            ),
        ]));
        let ours = answers.clone();
        let contexts = Arc::new(AtomicU32::new(0));
        let stub = Stub::start(move |seen| {
            let answers = ours.lock().unwrap();
            let (i, path) = if seen.target == "/api/context" {
                (0, "context")
            } else if seen.target == "/api/authorize/session" {
                (1, "session")
            } else if seen.target.starts_with("/api/rooms/") {
                (2, "room")
            } else {
                return Reply::new(418, "");
            };
            let (status, body) = &answers[i];
            let reply = Reply::new(*status, body);
            if path == "context" {
                let n = contexts.fetch_add(1, Ordering::SeqCst) + 1;
                return reply.header("Set-Cookie", &format!("sid={n}; Path=/; HttpOnly"));
            }
            reply
        })
        .await;
        Self { stub, answers }
    }

    pub(crate) fn base(&self) -> String {
        self.stub.base.clone()
    }

    /// Sets the answer of call `call` (0 context, 1 session, 2 room).
    pub(crate) fn set(&self, call: usize, status: u16, body: &str) {
        self.answers.lock().unwrap()[call] = (status, body.to_owned());
    }
}
