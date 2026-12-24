// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The conference page's load (`page.go`). The page is large (95 KB with
//! gzip), and some of the portal's addresses send 16 KiB of it and then
//! nothing, the same ones every time (measured 12-24): a read that goes quiet
//! for [`STALL`] is given up and asked again on a new connection, which
//! reaches another address as the name's answer rotates. Six tries miss once
//! in about two thousand loads. A slow page that keeps coming is read to its
//! end.
//!
//! Memory: one try at a time; the body as it came and the body decoded, each
//! at most [`BODY_LIMIT`](crate::auth::BODY_LIMIT).

use std::io::{self, Read};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use flate2::read::GzDecoder;
use olc_net::fetch;
use olc_net::http::{self, HttpError, HttpRequest, HttpResponse};
use olc_net::stream::{Offer, Target};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::auth::BODY_LIMIT;

/// The quiet a page read is given up after (`pageStall`).
pub(crate) const STALL: Duration = Duration::from_secs(4);
/// How often the page is asked (`pageTries`).
pub(crate) const TRIES: u32 = 6;
/// What all the tries may take (`pageLimit`).
pub(crate) const LIMIT: Duration = Duration::from_secs(30);

type Heard = Arc<Mutex<Instant>>;

/// A stream that says when it last brought something.
struct Kicking<S> {
    inner: S,
    heard: Heard,
}

impl<S: AsyncRead + Unpin> AsyncRead for Kicking<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let out = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            *self.heard.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
        }
        out
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Kicking<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A transport error's text. A protocol error quotes the line it could not
/// read after a colon; the line is the server's and does not go on.
pub(crate) fn cause(e: HttpError) -> String {
    match e {
        HttpError::Protocol(m) => format!("protocol error: {}", m.split(':').next().unwrap_or("")),
        e => e.to_string(),
    }
}

/// One try; `None` when it went quiet for `stall`.
async fn ask(
    target: &Target,
    req: &HttpRequest<'_>,
    stall: Duration,
) -> Option<Result<HttpResponse, String>> {
    let heard: Heard = Arc::new(Mutex::new(Instant::now()));
    let call = async {
        let dialed = olc_net::retry::dial_for(target, Offer::Fetch)
            .await
            .map_err(|e| e.to_string())?;
        let mut stream = Kicking {
            inner: dialed.stream,
            heard: heard.clone(),
        };
        if dialed.h2 {
            fetch::request_h2(stream, req).await
        } else {
            http::request(&mut stream, req).await
        }
        .map_err(cause)
    };
    let quiet = async {
        loop {
            let due = *heard.lock().unwrap_or_else(PoisonError::into_inner) + stall;
            if Instant::now() >= due {
                return;
            }
            tokio::time::sleep_until(due).await;
        }
    };
    tokio::select! {
        biased;
        got = call => Some(got),
        () = quiet => None,
    }
}

/// The answer's body, decoded when it came in gzip.
fn decoded(answer: &mut HttpResponse) -> Result<(), String> {
    if !answer
        .header("content-encoding")
        .is_some_and(|e| e.trim().eq_ignore_ascii_case("gzip"))
    {
        return Ok(());
    }
    let mut out = Vec::new();
    GzDecoder::new(answer.body.as_slice())
        .take(BODY_LIMIT as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| "read answer: invalid gzip".to_owned())?;
    if out.len() > BODY_LIMIT {
        return Err("read answer: response body too large".to_owned());
    }
    answer.body = out;
    Ok(())
}

/// `LoadPage`: the page at `target`, asked until a try does not stall. The
/// error is the cause alone and may name what the request named.
pub(crate) async fn load(
    target: &Target,
    headers: &[(&str, &str)],
    stall: Duration,
) -> Result<HttpResponse, String> {
    let req = HttpRequest {
        method: "GET",
        host: &target.authority,
        path: &target.path,
        headers,
        body: b"",
        max_body: BODY_LIMIT,
        timeout: LIMIT,
    };
    let tries = async {
        for _ in 0..TRIES {
            if let Some(got) = ask(target, &req, stall).await {
                let mut got = got?;
                decoded(&mut got)?;
                return Ok(got);
            }
        }
        Err("no bytes arrived".to_owned())
    };
    tokio::time::timeout(LIMIT, tries)
        .await
        .unwrap_or_else(|_| Err("context deadline exceeded".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_the_server_sent_is_not_quoted() {
        let text = cause(HttpError::Protocol("bad status line: acme 9301357".into()));
        assert_eq!(text, "protocol error: bad status line");
    }
}
