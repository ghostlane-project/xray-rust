// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Once;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::net::Scope;
use crate::stream::{parse_url, Dialed, TlsFuture};
use crate::testing::bounded;

const MS: fn(u64) -> Duration = Duration::from_millis;

/// What the server does with one request, in the order the requests come.
#[derive(Debug, Clone, Copy)]
enum Act {
    /// Answers and holds the connection.
    Keep,
    /// Answers with `Connection: close` and holds it.
    SaysClose,
    /// Answers as HTTP/1.0.
    Old,
    /// Answers with no length, ended by the end of the stream.
    Unsized,
    /// Answers in one chunk and the last.
    Chunked,
    /// Answers with more than the length says.
    Extra,
    /// Answers, then sends something nobody asked for.
    LaterExtra,
    /// Answers and closes, saying nothing of it.
    Shut,
    /// Reads the request and closes.
    Drop,
    /// Closes in the middle of the answer's head.
    Cut,
    /// Answers after this long.
    Late(u64),
    /// Reads the request and says nothing.
    Mute,
    /// The head, half of the body, then nothing.
    Half,
    /// The body a byte at a time, this long between two.
    Trickle(u64),
}

const BODY: &[u8] = b"0123456789";

#[derive(Default)]
struct Log {
    /// Connections taken.
    taken: AtomicUsize,
    /// Connections whose client side has ended.
    ended: AtomicUsize,
    /// Each request's connection (from 0) and head.
    requests: Mutex<Vec<(usize, String)>>,
}

impl Log {
    fn taken(&self) -> usize {
        self.taken.load(Ordering::SeqCst)
    }

    fn ended(&self) -> usize {
        self.ended.load(Ordering::SeqCst)
    }

    fn requests(&self) -> usize {
        held(&self.requests).len()
    }

    /// The act for the request that just came.
    fn next(&self, script: &[Act], conn: usize, head: String) -> Act {
        let mut requests = held(&self.requests);
        requests.push((conn, head));
        script.get(requests.len() - 1).copied().unwrap_or(Act::Keep)
    }

    /// Waits until `n` connections have ended.
    async fn ends(&self, n: usize) {
        while self.ended() < n {
            tokio::time::sleep(MS(5)).await;
        }
    }
}

/// The ports whose "TLS" picks `h2`.
static H2_PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());

/// A TLS connector that is no TLS: the stream as it is, `h2` to a port in
/// [`H2_PORTS`]. The connector is the process's; no other test of this crate
/// dials a TLS URL.
fn fake_tls() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        stream::set_tls_connector(Some(Arc::new(
            |tcp: TcpStream, _host: String, _offer: Offer| -> TlsFuture {
                Box::pin(async move {
                    let port = tcp.peer_addr()?.port();
                    let h2 = held(&H2_PORTS).contains(&port);
                    Ok(Dialed {
                        stream: Box::new(tcp),
                        h2,
                    })
                })
            },
        )));
    });
}

async fn answer_http1(mut s: TcpStream, script: Arc<Vec<Act>>, log: Arc<Log>, conn: usize) {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let end = loop {
            if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&got[..at]).into_owned();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if got.len() >= at + 4 + len {
                    break (head, at + 4 + len);
                }
            }
            match s.read(&mut buf).await {
                Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                _ => {
                    log.ended.fetch_add(1, Ordering::SeqCst);
                    return;
                }
            }
        };
        let (head, used) = end;
        got.drain(..used);
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        let body = std::str::from_utf8(BODY).unwrap();
        let act = log.next(&script, conn, head);
        let reply = match act {
            Act::Keep | Act::Shut | Act::LaterExtra => format!("{ok}{body}"),
            Act::SaysClose => {
                format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\n{body}")
            }
            Act::Old => format!("HTTP/1.0 200 OK\r\nContent-Length: 10\r\n\r\n{body}"),
            Act::Unsized => format!("HTTP/1.1 200 OK\r\n\r\n{body}"),
            Act::Chunked => format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n{body}\r\n0\r\n\r\n"
            ),
            Act::Extra => format!("{ok}{body}junk"),
            Act::Drop => return,
            Act::Cut => "HTTP/1.1 200 OK\r\nContent-Le".to_owned(),
            Act::Late(ms) => {
                tokio::time::sleep(MS(ms)).await;
                format!("{ok}{body}")
            }
            Act::Mute => String::new(),
            Act::Half => format!("{ok}01234"),
            Act::Trickle(ms) => {
                s.write_all(ok.as_bytes()).await.unwrap();
                for piece in BODY.chunks(1) {
                    tokio::time::sleep(MS(ms)).await;
                    s.write_all(piece).await.unwrap();
                }
                String::new()
            }
        };
        if s.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
        match act {
            Act::Shut | Act::Unsized | Act::Cut => return,
            Act::LaterExtra => {
                tokio::time::sleep(MS(20)).await;
                let _ = s.write_all(b"junk").await;
            }
            _ => {}
        }
    }
}

async fn answer_h2(s: TcpStream, script: Arc<Vec<Act>>, log: Arc<Log>, conn: usize) {
    let mut h2 = h2::server::handshake(s).await.unwrap();
    let mut waiting = Vec::new();
    while let Some(Ok((request, mut respond))) = h2.accept().await {
        let head = format!("{} {}", request.method(), request.uri());
        let act = log.next(&script, conn, head);
        match act {
            Act::Drop => return,
            Act::Mute => waiting.push(respond),
            _ => {
                let head = ::http::Response::new(());
                let mut tx = respond.send_response(head, false).unwrap();
                match act {
                    Act::Half => {
                        tx.send_data(Bytes::from_static(&BODY[..5]), false).unwrap();
                        std::mem::forget(tx);
                    }
                    _ => tx.send_data(Bytes::from_static(BODY), true).unwrap(),
                }
                if matches!(act, Act::Shut) {
                    // The answer is flushed, then the connection goes.
                    let _ = tokio::time::timeout(MS(20), h2.accept()).await;
                    return;
                }
            }
        }
    }
    log.ended.fetch_add(1, Ordering::SeqCst);
}

/// A server on loopback; the URL that reaches it.
async fn server_as(h2: bool, script: &[Act]) -> (Target, Arc<Log>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Log::default());
    {
        let mut ports = held(&H2_PORTS);
        ports.retain(|&p| p != port);
        if h2 {
            ports.push(port);
        }
    }
    let scheme = if h2 {
        fake_tls();
        "https"
    } else {
        "http"
    };
    let (script, theirs) = (Arc::new(script.to_vec()), log.clone());
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let conn = theirs.taken.fetch_add(1, Ordering::SeqCst);
            let (script, log) = (script.clone(), theirs.clone());
            if h2 {
                tokio::spawn(answer_h2(s, script, log, conn));
            } else {
                tokio::spawn(answer_http1(s, script, log, conn));
            }
        }
    });
    let t = parse_url(&format!("{scheme}://127.0.0.1:{port}/x")).unwrap();
    (t, log)
}

async fn server(script: &[Act]) -> (Target, Arc<Log>) {
    server_as(false, script).await
}

fn post(t: &Target) -> HttpRequest<'_> {
    HttpRequest {
        method: "POST",
        host: &t.authority,
        path: &t.path,
        headers: &[],
        body: b"a=1",
        max_body: 1024,
        timeout: MS(4000),
    }
}

async fn ask(s: &Session, t: &Target) -> Result<HttpResponse, HttpError> {
    s.fetch(t, &post(t), Options::new("test")).await
}

async fn ok(s: &Session, t: &Target) {
    assert_eq!(ask(s, t).await.unwrap().body, BODY);
}

/// The requests go one after another on one connection, with no `Connection`
/// header.
#[tokio::test]
async fn one_connection_takes_the_next_request() {
    bounded(async {
        for h2 in [false, true] {
            let (t, log) = server_as(h2, &[Act::Keep, Act::Chunked]).await;
            let s = Session::new();
            for _ in 0..3 {
                ok(&s, &t).await;
            }
            assert_eq!((log.taken(), log.requests()), (1, 3), "h2 {h2}");
            let heads = held(&log.requests).clone();
            assert!(heads
                .iter()
                .all(|(_, h)| !h.to_ascii_lowercase().contains("connection:")));
        }
    })
    .await;
}

#[tokio::test]
async fn a_connection_that_cannot_take_another_is_not_kept() {
    bounded(async {
        for act in [Act::SaysClose, Act::Old, Act::Unsized, Act::Extra] {
            let (t, log) = server(&[act]).await;
            let s = Session::new();
            ok(&s, &t).await;
            ok(&s, &t).await;
            assert_eq!((log.taken(), log.requests()), (2, 2), "{act:?}");
        }
        // The request's own word.
        let (t, log) = server(&[]).await;
        let s = Session::new();
        let mut req = post(&t);
        req.headers = &[("Connection", "close")];
        s.fetch(&t, &req, Options::new("test")).await.unwrap();
        ok(&s, &t).await;
        assert_eq!(log.taken(), 2);
        // A body past its bound leaves bytes behind.
        let (t, log) = server(&[]).await;
        let s = Session::new();
        let mut req = post(&t);
        req.max_body = 3;
        assert!(matches!(
            s.fetch(&t, &req, Options::new("test")).await,
            Err(HttpError::TooLarge)
        ));
        ok(&s, &t).await;
        assert_eq!(log.taken(), 2);
    })
    .await;
}

/// A connection that ended, or brought bytes, while it was idle is replaced
/// before anything is written to it: a `once` request goes all the same.
#[tokio::test]
async fn a_kept_connection_is_looked_at_before_each_use() {
    bounded(async {
        for (h2, act) in [
            (false, Act::Shut),
            (false, Act::LaterExtra),
            (true, Act::Shut),
        ] {
            let (t, log) = server_as(h2, &[act]).await;
            let s = Session::new();
            ok(&s, &t).await;
            tokio::time::sleep(MS(100)).await;
            let got = s.fetch(&t, &post(&t), Options::new("test").once()).await;
            assert_eq!(got.unwrap().body, BODY, "h2 {h2}, {act:?}");
            assert_eq!((log.taken(), log.requests()), (2, 2), "h2 {h2}, {act:?}");
        }
    })
    .await;
}

/// The server closes when it reads the request on a kept connection: the
/// request is sent once more, unless it is a `once` one.
#[tokio::test]
async fn a_dead_kept_connection_is_replaced_once() {
    bounded(async {
        for h2 in [false, true] {
            let (t, log) = server_as(h2, &[Act::Keep, Act::Drop]).await;
            let s = Session::new();
            ok(&s, &t).await;
            ok(&s, &t).await;
            assert_eq!((log.taken(), log.requests()), (2, 3), "h2 {h2}");

            let (t, log) = server_as(h2, &[Act::Keep, Act::Drop]).await;
            let s = Session::new();
            ok(&s, &t).await;
            let got = s.fetch(&t, &post(&t), Options::new("test").once()).await;
            assert!(
                matches!(got, Err(HttpError::Io(_) | HttpError::Protocol(_))),
                "h2 {h2}: {got:?}"
            );
            assert_eq!((log.taken(), log.requests()), (1, 2), "h2 {h2}");
            // The next request has a connection of its own.
            ok(&s, &t).await;
            assert_eq!(log.taken(), 2);

            // Once more, not again and again.
            let (t, log) = server_as(h2, &[Act::Keep, Act::Drop, Act::Drop]).await;
            let s = Session::new();
            ok(&s, &t).await;
            assert!(ask(&s, &t).await.is_err());
            assert_eq!((log.taken(), log.requests()), (2, 3), "h2 {h2}");
        }
    })
    .await;
}

/// An error after the first byte of an answer, or on a new connection, is an
/// error.
#[tokio::test]
async fn an_answered_or_new_connections_failure_is_said() {
    bounded(async {
        let (t, log) = server(&[Act::Keep, Act::Cut]).await;
        let s = Session::new();
        ok(&s, &t).await;
        assert!(matches!(ask(&s, &t).await, Err(HttpError::Protocol(_))));
        assert_eq!((log.taken(), log.requests()), (1, 2));

        for h2 in [false, true] {
            let (t, log) = server_as(h2, &[Act::Drop]).await;
            assert!(ask(&Session::new(), &t).await.is_err());
            assert_eq!((log.taken(), log.requests()), (1, 1), "h2 {h2}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_late_answer_takes_its_connection_with_it() {
    bounded(async {
        let (t, log) = server(&[Act::Late(500)]).await;
        let s = Session::new();
        let mut req = post(&t);
        req.timeout = MS(100);
        assert!(matches!(
            s.fetch(&t, &req, Options::new("test")).await,
            Err(HttpError::Timeout)
        ));
        ok(&s, &t).await;
        assert_eq!(log.taken(), 2);
    })
    .await;
}

#[tokio::test]
async fn two_sessions_share_nothing_and_a_dropped_one_closes_all() {
    bounded(async {
        for h2 in [false, true] {
            let (t, log) = server_as(h2, &[]).await;
            let (a, b) = (Session::new(), Session::new());
            ok(&a, &t).await;
            ok(&b, &t).await;
            assert_eq!(log.taken(), 2, "h2 {h2}");
            let clone = a.clone();
            drop(a);
            ok(&clone, &t).await;
            assert_eq!((log.taken(), log.ended()), (2, 0), "a clone is the same");
            drop((clone, b));
            log.ends(2).await;
        }
    })
    .await;
}

#[tokio::test]
async fn at_most_four_idle_connections_are_kept() {
    bounded(async {
        let mut servers = Vec::new();
        let s = Session::new();
        for _ in 0..=IDLE_MAX {
            let (t, log) = server(&[]).await;
            ok(&s, &t).await;
            servers.push((t, log));
        }
        // The oldest went.
        servers[0].1.ends(1).await;
        assert!(servers[1..].iter().all(|(_, log)| log.ended() == 0));
        assert_eq!(held(&s.0.pool).idle.len(), IDLE_MAX);
    })
    .await;
}

#[tokio::test]
async fn an_h2_connection_takes_requests_side_by_side() {
    bounded(async {
        let (t, log) = server_as(true, &[]).await;
        let s = Session::new();
        assert!(!s.multiplexes(&t));
        ok(&s, &t).await;
        assert!(s.multiplexes(&t));
        tokio::join!(ok(&s, &t), ok(&s, &t));
        assert_eq!((log.taken(), log.requests()), (1, 3));

        let (t, log) = server(&[]).await;
        ok(&s, &t).await;
        assert!(!s.multiplexes(&t));
        tokio::join!(ok(&s, &t), ok(&s, &t));
        assert_eq!(log.taken(), 2, "HTTP/1.1: one beside the other");
    })
    .await;
}

#[tokio::test]
async fn a_warmed_connection_is_the_requests() {
    bounded(async {
        for h2 in [false, true] {
            // Ready before the request, and not yet ready.
            for pause in [50, 0] {
                let (t, log) = server_as(h2, &[]).await;
                let s = Session::new();
                s.warm(&t);
                s.warm(&t);
                tokio::time::sleep(MS(pause)).await;
                ok(&s, &t).await;
                ok(&s, &t).await;
                assert_eq!((log.taken(), log.requests()), (1, 2), "h2 {h2}, {pause}");
            }
        }
        let (t, log) = server(&[]).await;
        let s = Session::new();
        s.warm(&t);
        tokio::time::sleep(MS(50)).await;
        assert_eq!((log.taken(), log.requests()), (1, 0));
        drop(s);
        log.ends(1).await;
    })
    .await;
}

/// The scope's lookup is asked once for a name, by the requests and by what
/// is warmed.
#[tokio::test]
async fn a_name_is_looked_up_once_a_session() {
    bounded(async {
        let (t, log) = server(&[Act::SaysClose, Act::SaysClose]).await;
        let t = parse_url(&format!("http://portal.test:{}/x", t.port)).unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let scope = Scope {
            protector: None,
            lookup: Some(Arc::new(move |name: String| {
                assert_eq!(name, "portal.test");
                count.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(vec![IpAddr::from([127, 0, 0, 1])]) })
            })),
        };
        net::scoped(scope.clone(), async {
            let s = Session::new();
            ok(&s, &t).await;
            ok(&s, &t).await;
            s.warm(&t);
            ok(&s, &t).await;
        })
        .await;
        assert_eq!((log.taken(), asked.load(Ordering::SeqCst)), (3, 1));
        net::scoped(scope, ok(&Session::new(), &t)).await;
        assert_eq!(asked.load(Ordering::SeqCst), 2, "another session asks");
    })
    .await;
}

#[test]
fn the_line_names_the_step_and_the_times() {
    let times = Times {
        lookup: MS(3),
        whole: MS(20),
        tls: MS(9),
    };
    assert_eq!(
        words("join", MS(41), times),
        "http: join: 41 ms (lookup 3, dial 8, tls 9)"
    );
    assert_eq!(
        words("join", MS(41), Times::default()),
        "http: join: 41 ms (lookup 0, dial 0, tls 0)"
    );
}

/// The port of a server nobody runs.
async fn closed() -> Target {
    let port = {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ln.local_addr().unwrap().port()
    };
    parse_url(&format!("http://127.0.0.1:{port}/")).unwrap()
}

#[tokio::test]
async fn a_dial_is_tried_again_only_where_asked_and_within_the_calls_bound() {
    bounded(async {
        let t = closed().await;
        let s = Session::new();
        let refused = |e: Result<HttpResponse, HttpError>| {
            assert!(
                matches!(&e, Err(HttpError::Io(e)) if e.kind() == io::ErrorKind::ConnectionRefused),
                "{e:?}"
            );
        };
        let began = Instant::now();
        refused(ask(&s, &t).await);
        assert!(began.elapsed() < MS(400), "{:?}", began.elapsed());
        let began = Instant::now();
        refused(s.fetch(&t, &post(&t), Options::new("test").retried()).await);
        assert!(began.elapsed() >= MS(1500), "{:?}", began.elapsed());
        let mut req = post(&t);
        req.timeout = MS(700);
        let began = Instant::now();
        let got = s.fetch(&t, &req, Options::new("test").retried()).await;
        assert!(matches!(got, Err(HttpError::Timeout)), "{got:?}");
        assert!(began.elapsed() < MS(1400), "{:?}", began.elapsed());
    })
    .await;
}

/// One POST along a route that bounds a silence at `limit`.
async fn bounded_post(t: &Target, limit: Duration) -> Result<HttpResponse, HttpError> {
    let route = Route {
        answer: Some(limit),
        ..Route::default()
    };
    let opts = Options {
        route,
        ..Options::new("test").retried()
    };
    Session::new().fetch(t, &post(t), opts).await
}

/// A request is written once, unless the route bounds the wait for its
/// answer.
#[tokio::test]
async fn a_silent_answer_is_asked_again_only_where_the_route_says() {
    bounded(async {
        let mute = [Act::Mute; 16];
        let (t, log) = server(&mute).await;
        let mut req = post(&t);
        req.timeout = MS(1000);
        let s = Session::new();
        let got = s.fetch(&t, &req, Options::new("test")).await;
        assert!(matches!(got, Err(HttpError::Timeout)));
        assert_eq!(log.taken(), 1);
        let route = Route {
            answer: Some(MS(300)),
            ..Route::default()
        };
        let opts = Options {
            route,
            ..Options::new("test")
        };
        let got = s.fetch(&t, &req, opts).await;
        assert!(matches!(got, Err(HttpError::Timeout)));
        assert_eq!(log.taken(), 1 + 4);
    })
    .await;
}

/// Some addresses pass the start of an answer and then nothing: the bound is
/// on silence, not on the answer's first byte.
#[tokio::test]
async fn an_answer_that_stops_halfway_is_asked_again() {
    bounded(async {
        for h2 in [false, true] {
            let (t, log) = server_as(h2, &[Act::Half]).await;
            let got = bounded_post(&t, MS(300)).await.unwrap();
            assert_eq!(got.body, BODY);
            assert_eq!(log.taken(), 2, "h2 {h2}");
        }
    })
    .await;
}

/// An answer that keeps coming is read to its end, however long it takes.
#[tokio::test]
async fn an_answer_that_keeps_coming_is_read_whole() {
    bounded(async {
        let (t, log) = server(&[Act::Trickle(100)]).await;
        let began = Instant::now();
        let got = bounded_post(&t, MS(400)).await.unwrap();
        assert_eq!(got.body, BODY);
        assert!(began.elapsed() >= MS(1000), "{:?}", began.elapsed());
        assert_eq!(log.taken(), 1);
    })
    .await;
}
