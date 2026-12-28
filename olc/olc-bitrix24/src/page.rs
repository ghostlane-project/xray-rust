// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The conference page's load (`page.go`). The page is large (326 450 bytes,
//! 95 127 with gzip, measured on two conferences), and some of the portal's addresses send 16 KiB of it and then
//! nothing, the same ones every time (measured 12-24): once a read has been
//! quiet for [`BESIDE`] another address is asked beside it, and the first
//! whole page is taken; one quiet for [`STALL`] is given up, and one that
//! breaks off is asked again. Six tries miss
//! once in about two thousand loads. A slow page that keeps coming is read to
//! its end.
//!
//! Memory: at most [`AT_ONCE`] tries at a time, each the body as it came, at most
//! [`PAGE_RAW_LIMIT`](crate::auth::PAGE_RAW_LIMIT), and the body decoded, at
//! most [`PAGE_LIMIT`](crate::auth::PAGE_LIMIT).

use olc_net::net::{Known, Route};
use std::future::{poll_fn, Future};
use std::io::{self, Read};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use flate2::read::GzDecoder;
use olc_net::fetch;
use olc_net::http::{self, HttpError, HttpRequest, HttpResponse};
use olc_net::stream::{host_port, Offer, Target};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::auth::{PAGE_LIMIT, PAGE_RAW_LIMIT};

/// The quiet a page read is given up after (`pageStall`).
pub(crate) const STALL: Duration = Duration::from_secs(4);
/// The quiet after which another address is asked beside this one. Seven of a
/// portal's 25 addresses stop every answer after some 14 KB, so more than
/// one first load in four met one and waited [`STALL`].
pub(crate) const BESIDE: Duration = Duration::from_secs(1);
/// The most tries at one time.
const AT_ONCE: usize = 3;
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

/// Why a try brought no page.
struct Failed {
    cause: String,
    /// The answer broke off, which the next one may not.
    again: bool,
}

/// One request for the page on a connection of its own.
struct Try<'a> {
    call: Pin<Box<dyn Future<Output = Result<HttpResponse, Failed>> + Send + 'a>>,
    heard: Heard,
    dialling: Arc<Mutex<Option<IpAddr>>>,
}

impl<'a> Try<'a> {
    fn start(target: &'a Target, req: &'a HttpRequest<'a>, known: &'a Known) -> Self {
        let heard: Heard = Arc::new(Mutex::new(Instant::now()));
        let dialling = Arc::new(Mutex::new(None));
        let (ear, at) = (heard.clone(), dialling.clone());
        let call = Box::pin(async move {
            // A handshake is part of the try: its quiet covers it.
            let route = Route {
                known: Some(known),
                dialling: Some(&at),
                handshake: None,
                answer: None,
            };
            let dialed = olc_net::retry::dial_for_route(target, Offer::Fetch, &route)
                .await
                .map_err(|e| Failed {
                    cause: e.to_string(),
                    again: false,
                })?;
            let mut stream = Kicking {
                inner: dialed.stream,
                heard: ear,
            };
            if dialed.h2 {
                fetch::request_h2(stream, req).await
            } else {
                http::request(&mut stream, req).await
            }
            .map_err(|e| Failed {
                again: matches!(e, HttpError::Io(_) | HttpError::Protocol(_)),
                cause: cause(e),
            })
        });
        Self {
            call,
            heard,
            dialling,
        }
    }

    /// When it last brought something, or began.
    fn heard(&self) -> Instant {
        *self.heard.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The address it is at.
    fn at(&self) -> Option<IpAddr> {
        *self.dialling.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The first of `tries` to end, taken out of them.
async fn ended<'a>(tries: &mut Vec<Try<'a>>) -> (Try<'a>, Result<HttpResponse, Failed>) {
    let (i, got) = poll_fn(|cx| {
        for (i, t) in tries.iter_mut().enumerate() {
            if let Poll::Ready(got) = t.call.as_mut().poll(cx) {
                return Poll::Ready((i, got));
            }
        }
        Poll::Pending
    })
    .await;
    (tries.remove(i), got)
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
        .take(PAGE_LIMIT as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| "read answer: invalid gzip".to_owned())?;
    if out.len() > PAGE_LIMIT {
        return Err("read answer: response body too large".to_owned());
    }
    answer.body = out;
    Ok(())
}

/// `LoadPage`: the page at `target`, asked until a try brings it whole. The
/// error is the cause alone and may name what the request named.
pub(crate) async fn load(
    target: &Target,
    headers: &[(&str, &str)],
    stall: Duration,
    known: &Known,
) -> Result<HttpResponse, String> {
    let req = HttpRequest {
        method: "GET",
        host: &target.authority,
        path: &target.path,
        headers,
        body: b"",
        max_body: PAGE_RAW_LIMIT,
        timeout: LIMIT,
    };
    let name = host_port(target);
    let load = async {
        let mut tries: Vec<Try> = Vec::with_capacity(AT_ONCE);
        let mut asked = 0;
        loop {
            let now = Instant::now();
            // The next dial goes past an address that is quiet. One that
            // comes through after all is `good` again.
            let beside = BESIDE.min(stall);
            for t in tries.iter().filter(|t| now >= t.heard() + beside) {
                if let Some(ip) = t.at() {
                    known.stalled(&name, ip);
                }
            }
            tries.retain(|t| now < t.heard() + stall);
            let quiet = tries.iter().all(|t| now >= t.heard() + beside);
            if asked < TRIES && tries.len() < AT_ONCE && quiet {
                asked += 1;
                tries.push(Try::start(target, &req, known));
            }
            // Another may be asked once all are quiet, the last one to bring
            // something being the one to wait for; else the first to stall.
            let due = if asked < TRIES && tries.len() < AT_ONCE {
                tries.iter().map(|t| t.heard() + beside).max()
            } else {
                tries.iter().map(|t| t.heard() + stall).min()
            };
            let Some(due) = due else {
                known.forget(&name);
                return Err("no bytes arrived".to_owned());
            };
            let (done, got) = tokio::select! {
                biased;
                ended = ended(&mut tries) => ended,
                () = tokio::time::sleep_until(due) => continue,
            };
            let mut got = match got {
                Ok(got) => got,
                Err(e) => {
                    if e.again {
                        if let Some(ip) = done.at() {
                            known.stalled(&name, ip);
                        }
                    }
                    if !tries.is_empty() || (e.again && asked < TRIES) {
                        continue;
                    }
                    return Err(e.cause);
                }
            };
            // Any other status is read as itself, whatever it says of its
            // body.
            if got.status == 200 {
                decoded(&mut got)?;
                // The whole page came: the portal's other calls go there
                // first.
                if let Some(ip) = done.at() {
                    known.good(&name, ip);
                }
            }
            return Ok(got);
        }
    };
    tokio::time::timeout(LIMIT, load)
        .await
        .unwrap_or_else(|_| Err("context deadline exceeded".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[cfg(target_os = "linux")]
    use tokio::net::TcpListener;

    /// Two addresses of one name, the first stalling after the headers: the
    /// next try begins at the other.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_try_after_a_stall_begins_at_another_address() {
        async fn answering(listener: TcpListener, whole: bool) {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = [0u8; 1024];
                    let _ = s.read(&mut head).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
                        .await;
                    if whole {
                        let _ = s.write_all(b"ok").await;
                    }
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        }
        let bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = bad.local_addr().unwrap().port();
        let good = TcpListener::bind(("127.0.0.2", port)).await.unwrap();
        tokio::spawn(answering(bad, false));
        tokio::spawn(answering(good, true));
        let addrs = ["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()];
        let target = olc_net::stream::parse_url(&format!("http://portal.test:{port}/x")).unwrap();
        let known = Known::default();
        known.fix(&format!("portal.test:{port}"), &addrs);
        let got = load(&target, &[], Duration::from_millis(300), &known)
            .await
            .unwrap();
        assert_eq!(got.body, b"ok");
    }

    /// What one address of the name does with a page of two bytes: the pause
    /// before the second, `None` for one that never comes.
    #[cfg(target_os = "linux")]
    async fn addresses(pauses: [Option<Duration>; 2]) -> (Target, Known, String) {
        let mut port = 0;
        for (ip, pause) in ["127.0.0.1", "127.0.0.2"].into_iter().zip(pauses) {
            let listener = TcpListener::bind((ip, port)).await.unwrap();
            port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut head = [0u8; 1024];
                        let _ = s.read(&mut head).await;
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no")
                            .await;
                        tokio::time::sleep(pause.unwrap_or(Duration::from_secs(60))).await;
                        let _ = s.write_all(b"k").await;
                    });
                }
            });
        }
        let name = format!("portal.test:{port}");
        let known = Known::default();
        known.fix(
            &name,
            &["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        );
        let target = olc_net::stream::parse_url(&format!("http://{name}/x")).unwrap();
        (target, known, name)
    }

    /// The address dialled first after a load.
    #[cfg(target_os = "linux")]
    fn first(known: &Known, name: &str) -> String {
        let mut addrs = ["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()];
        known.order(name, &mut addrs);
        addrs[0].to_string()
    }

    /// An address that stops in the middle costs a second, not the whole
    /// stall: another is asked beside it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_quiet_address_costs_a_second() {
        let (target, known, name) = addresses([None, Some(Duration::ZERO)]).await;
        let began = std::time::Instant::now();
        let got = load(&target, &[], STALL, &known).await.unwrap();
        let took = began.elapsed();
        assert_eq!(got.body, b"ok");
        assert!(took >= BESIDE && took < BESIDE * 2, "{took:?}");
        assert_eq!(first(&known, &name), "127.0.0.2");
    }

    /// The first is not given up when another is asked: a slow one that comes
    /// through is taken, and the portal's other calls go there.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_slow_address_still_wins_over_a_silent_one() {
        let pause = BESIDE + Duration::from_millis(500);
        let (target, known, name) = addresses([Some(pause), None]).await;
        let began = std::time::Instant::now();
        let got = load(&target, &[], STALL, &known).await.unwrap();
        let took = began.elapsed();
        assert_eq!(got.body, b"ok");
        assert!(took >= pause && took < BESIDE * 3, "{took:?}");
        assert_eq!(first(&known, &name), "127.0.0.1");
    }

    #[test]
    fn a_line_the_server_sent_is_not_quoted() {
        let text = cause(HttpError::Protocol("bad status line: acme 9301357".into()));
        assert_eq!(text, "protocol error: bad status line");
    }
}
