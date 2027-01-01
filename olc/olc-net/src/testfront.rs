// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! For the tests of the crates that sign in: a server in front of a fake
//! service that keeps its connections, as a real one does, takes `delay` a
//! round trip and counts. Each request goes on to the fake on a connection of
//! its own, so a fake that answers one request a connection serves. A body
//! that names the fake's address is given the front's in its place.

#![allow(clippy::unwrap_used, clippy::missing_panics_doc)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

#[derive(Default)]
struct Counts {
    connections: AtomicUsize,
    requests: AtomicUsize,
}

/// The server; it stops taking connections when dropped.
pub struct Front {
    /// `http://127.0.0.1:<port>`.
    pub base: String,
    counts: Arc<Counts>,
    task: tokio::task::JoinHandle<()>,
}

impl Front {
    /// In front of the fake at `upstream` (`http://host:port`).
    pub async fn start(upstream: &str, delay: Duration) -> Self {
        let upstream = upstream
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let own = listener.local_addr().unwrap().to_string();
        let base = format!("http://{own}");
        let counts = Arc::new(Counts::default());
        let theirs = counts.clone();
        let task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                theirs.connections.fetch_add(1, Ordering::SeqCst);
                let names = (upstream.clone(), own.clone());
                tokio::spawn(serve(client, names, delay, theirs.clone()));
            }
        });
        Self { base, counts, task }
    }

    #[must_use]
    pub fn connections(&self) -> usize {
        self.counts.connections.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn requests(&self) -> usize {
        self.counts.requests.load(Ordering::SeqCst)
    }
}

impl Drop for Front {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The round trips that `attempt` counts by the clock, tried again up to five
/// times while they are above `enough`: a busy machine only adds to them, so
/// the fewest are the ones the code takes.
pub async fn fewest_trips<F>(enough: u128, mut attempt: impl FnMut() -> F) -> u128
where
    F: std::future::Future<Output = u128>,
{
    let mut fewest = u128::MAX;
    for _ in 0..5 {
        fewest = fewest.min(attempt().await);
        if fewest <= enough {
            break;
        }
    }
    fewest
}

fn head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|at| at + 4)
}

fn length(head: &str) -> Option<usize> {
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())?
    })
}

/// `names` are the fake's address and the front's.
async fn serve(
    mut client: TcpStream,
    names: (String, String),
    delay: Duration,
    counts: Arc<Counts>,
) {
    // The handshake's round trip: over by the time a warmed connection is used.
    let ready = Instant::now() + delay;
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let used = loop {
            if let Some(at) = head_end(&got) {
                let head = String::from_utf8_lossy(&got[..at]);
                let used = at + length(&head).unwrap_or(0);
                if got.len() >= used {
                    break used;
                }
            }
            match client.read(&mut buf).await {
                Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                _ => return,
            }
        };
        let request: Vec<u8> = got.drain(..used).collect();
        counts.requests.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep_until(ready).await;
        tokio::time::sleep(delay).await;
        let Some(reply) = forward(&names, &request).await else {
            return;
        };
        if client.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// The fake's whole answer, without its `Connection: close`.
async fn forward((upstream, own): &(String, String), request: &[u8]) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect(upstream).await.ok()?;
    s.write_all(request).await.ok()?;
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if let Some(at) = head_end(&got) {
            let head = String::from_utf8_lossy(&got[..at]);
            if length(&head).is_some_and(|n| got.len() >= at + n) {
                break;
            }
        }
        match s.read(&mut buf).await {
            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    let at = head_end(&got)?;
    let head = std::str::from_utf8(&got[..at]).ok()?;
    let body = match std::str::from_utf8(&got[at..]) {
        Ok(text) => text.replace(upstream, own).into_bytes(),
        Err(_) => got[at..].to_vec(),
    };
    let mut out: String = head
        .trim_end()
        .split("\r\n")
        .filter(|line| {
            let line = line.to_ascii_lowercase();
            line != "connection: close" && !line.starts_with("content-length:")
        })
        .map(|line| format!("{line}\r\n"))
        .collect();
    if !head.to_ascii_lowercase().contains("transfer-encoding") {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(&body);
    Some(out)
}
