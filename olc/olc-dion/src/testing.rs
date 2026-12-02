// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! A loopback HTTP server for the tests: it keeps every request as it
//! was written and answers with what the test's closure returns. One
//! request per connection, as `olc_net` sends them, over plain HTTP/1.1
//! (an `http://` base).

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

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
}

impl Reply {
    pub(crate) fn new(status: u16, body: impl AsRef<[u8]>) -> Self {
        Self {
            status,
            body: body.as_ref().to_vec(),
        }
    }
}

/// The server. It stops when dropped.
pub(crate) struct Stub {
    /// `http://127.0.0.1:<port>`.
    pub(crate) base: String,
    /// The `Host` a request to it carries.
    pub(crate) host: String,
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
    if reply.status != 204 {
        head.push_str(&format!("Content-Length: {}\r\n", reply.body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = s.write_all(head.as_bytes()).await;
    if reply.status != 204 {
        let _ = s.write_all(&reply.body).await;
    }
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
                    write_reply(&mut s, &reply).await;
                });
            }
        });
        Self {
            base: format!("http://{host}"),
            host,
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

/// A client frame as it arrived on the wire.
#[derive(Debug)]
pub(crate) struct WsFrame {
    pub(crate) fin: bool,
    pub(crate) opcode: u8,
    pub(crate) payload: Vec<u8>,
}

impl WsFrame {
    pub(crate) fn text(&self) -> &str {
        std::str::from_utf8(&self.payload).unwrap()
    }
}

/// One WebSocket connection as the server end of it: the handshake
/// answered, the client's frames read raw, text written. After
/// `olc-vkcalls`' fake SFU.
pub(crate) struct WsFake {
    /// The handshake request's head, header lines included.
    pub(crate) head: String,
    read: OwnedReadHalf,
    write: tokio::sync::Mutex<OwnedWriteHalf>,
}

impl WsFake {
    /// A listener on loopback and the `ws://` URL that reaches it (the
    /// path and query are the test's to add).
    pub(crate) async fn listen() -> (TcpListener, String) {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("ws://{}", ln.local_addr().unwrap());
        (ln, base)
    }

    /// Accepts one connection and answers its handshake with `status`
    /// (`101 Switching Protocols` upgrades).
    pub(crate) async fn accept(ln: &TcpListener, status: &str) -> Self {
        let (stream, _) = ln.accept().await.unwrap();
        let (mut read, mut write) = stream.into_split();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            read.read_exact(&mut byte).await.unwrap();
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
        let accept = STANDARD.encode(hash.finalize());
        let reply = if status.starts_with("101") {
            format!(
                "HTTP/1.1 {status}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
        } else {
            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        };
        write.write_all(reply.as_bytes()).await.unwrap();
        Self {
            head,
            read,
            write: tokio::sync::Mutex::new(write),
        }
    }

    /// The header lines of the handshake request, as (name, value).
    pub(crate) fn headers(&self) -> Vec<(String, String)> {
        self.head
            .split("\r\n")
            .skip(1)
            .filter_map(|l| l.split_once(": "))
            .map(|(n, v)| (n.to_owned(), v.to_owned()))
            .collect()
    }

    /// The request line.
    pub(crate) fn request_line(&self) -> &str {
        self.head.lines().next().unwrap()
    }

    /// The next raw client frame; none at the end of the stream.
    pub(crate) async fn frame(&mut self) -> Option<WsFrame> {
        let mut head = [0u8; 2];
        self.read.read_exact(&mut head).await.ok()?;
        assert!(head[1] & 0x80 != 0, "a client frame is masked");
        let len = match head[1] & 0x7f {
            126 => {
                let mut ext = [0u8; 2];
                self.read.read_exact(&mut ext).await.ok()?;
                u64::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                self.read.read_exact(&mut ext).await.ok()?;
                u64::from_be_bytes(ext)
            }
            n => u64::from(n),
        };
        let mut mask = [0u8; 4];
        self.read.read_exact(&mut mask).await.ok()?;
        let mut payload = vec![0u8; usize::try_from(len).unwrap()];
        self.read.read_exact(&mut payload).await.ok()?;
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        Some(WsFrame {
            fin: head[0] & 0x80 != 0,
            opcode: head[0] & 0x0f,
            payload,
        })
    }

    /// The next client text frame, skipping nothing: a close frame or the
    /// end of the stream is none.
    pub(crate) async fn text(&mut self) -> Option<String> {
        let f = self.frame().await?;
        (f.opcode == 1).then(|| f.text().to_owned())
    }

    async fn write_frame(&self, opcode: u8, payload: &[u8]) {
        let mut frame = vec![0x80 | opcode];
        let len = payload.len();
        if len < 126 {
            frame.push(u8::try_from(len).unwrap());
        } else if len <= 0xffff {
            frame.push(126);
            frame.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        let _ = self.write.lock().await.write_all(&frame).await;
    }

    /// Writes one text frame.
    pub(crate) async fn send(&self, text: &str) {
        self.write_frame(1, text.as_bytes()).await;
    }

    /// Writes a close frame with this status.
    pub(crate) async fn send_close(&self, code: u16) {
        self.write_frame(8, &code.to_be_bytes()).await;
    }

    /// Ends the connection from this side, with no close frame.
    pub(crate) async fn hang_up(self) {
        let _ = self.write.lock().await.shutdown().await;
    }
}
