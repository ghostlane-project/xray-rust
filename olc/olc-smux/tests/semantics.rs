// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! smux's rules, one at a time, against a hand-driven peer: each test writes
//! frames as bytes and reads what olc-smux writes back.

use std::io::ErrorKind;
use std::time::Duration;

use olc_smux::frame::{encode_upd, Cmd, Header, HEADER_SIZE};
use olc_smux::{Config, Error, HostClass, Session, Stream, VP8CHANNEL_MAX_PAYLOAD};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// The peer: raw frames over one end of a duplex.
struct Raw {
    io: DuplexStream,
}

impl Raw {
    async fn send_header(&mut self, version: u8, cmd: u8, sid: u32, payload: &[u8]) {
        let h = Header {
            version,
            cmd,
            length: payload.len() as u16,
            sid,
        };
        self.io.write_all(&h.encode()).await.unwrap();
        self.io.write_all(payload).await.unwrap();
    }

    async fn send(&mut self, cmd: Cmd, sid: u32, payload: &[u8]) {
        self.send_header(2, cmd as u8, sid, payload).await;
    }

    async fn upd(&mut self, sid: u32, consumed: u32, window: u32) {
        self.send(Cmd::Upd, sid, &encode_upd(consumed, window))
            .await;
    }

    /// The next frame, NOPs skipped; `None` at EOF.
    async fn next(&mut self) -> Option<(Cmd, u32, Vec<u8>)> {
        loop {
            let mut h = [0u8; HEADER_SIZE];
            if self.io.read_exact(&mut h).await.is_err() {
                return None;
            }
            let h = Header::decode(h);
            let cmd = h.validate().expect("olc-smux writes valid frames");
            let mut data = vec![0u8; h.length as usize];
            self.io.read_exact(&mut data).await.unwrap();
            if cmd != Cmd::Nop {
                return Some((cmd, h.sid, data));
            }
        }
    }

    /// The next frame within `d` (paused clock), or `None`.
    async fn next_within(&mut self, d: Duration) -> Option<(Cmd, u32, Vec<u8>)> {
        tokio::time::timeout(d, self.next()).await.ok().flatten()
    }
}

fn cfg() -> Config {
    watchdog();
    let mut c = Config::go_default();
    c.keep_alive = None;
    c
}

/// Aborts the test binary after ten minutes, so that a hang cannot hold the
/// shared build box.
fn watchdog() {
    static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(600));
            eprintln!("WATCHDOG: the test binary still runs after 600 s; aborting");
            std::process::abort();
        });
    });
}

fn server(cfg: Config) -> (Session, JoinHandle<Result<(), Error>>, Raw) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let (s, d) = Session::server(a, cfg).unwrap();
    (s, tokio::spawn(d), Raw { io: b })
}

fn client(cfg: Config) -> (Session, JoinHandle<Result<(), Error>>, Raw) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let (s, d) = Session::client(a, cfg).unwrap();
    (s, tokio::spawn(d), Raw { io: b })
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(10)).await;
}

async fn read_some(st: &mut Stream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let k = st.read(&mut buf).await.unwrap();
    buf.truncate(k);
    buf
}

// smux/session.go:426-445 (SYN), 459-486 (PSH), stream.go:277-297 (first-read UPD),
// session.go:153-156,189 (ids by side).
#[tokio::test(start_paused = true)]
async fn peer_streams_are_accepted_and_ids_follow_the_side() {
    let (s, _d, mut raw) = server(cfg());
    raw.send(Cmd::Syn, 3, &[]).await;
    raw.send(Cmd::Psh, 3, b"hi").await;
    let mut st = s.accept_stream().await.unwrap();
    assert_eq!(st.id(), 3);
    assert_eq!(read_some(&mut st, 100).await, b"hi");
    // The first read sends UPD(consumed 2, window = own MaxStreamBuffer 65536).
    assert_eq!(
        raw.next().await,
        Some((Cmd::Upd, 3, encode_upd(2, 65536).to_vec()))
    );
    // A server opens even ids from 2.
    let a = s.open_stream().await.unwrap();
    let b = s.open_stream().await.unwrap();
    assert_eq!((a.id(), b.id()), (2, 4));
    assert_eq!(raw.next().await, Some((Cmd::Syn, 2, vec![])));
    assert_eq!(raw.next().await, Some((Cmd::Syn, 4, vec![])));
    // A client opens odd ids from 3.
    let (c, _cd, mut craw) = client(cfg());
    let x = c.open_stream().await.unwrap();
    let y = c.open_stream().await.unwrap();
    assert_eq!((x.id(), y.id()), (3, 5));
    assert_eq!(craw.next().await, Some((Cmd::Syn, 3, vec![])));
    assert_eq!(craw.next().await, Some((Cmd::Syn, 5, vec![])));
}

// smux/session.go:433 (a SYN for a sid in use), 460-462 (zero-length PSH),
// 482-485 (data for an unknown sid takes no tokens), 455 and 508 (FIN and UPD
// for an unknown sid).
#[tokio::test(start_paused = true)]
async fn what_go_ignores_is_ignored() {
    let (s, _d, mut raw) = server(cfg());
    raw.send(Cmd::Syn, 3, &[]).await;
    raw.send(Cmd::Psh, 3, &[]).await;
    raw.send(Cmd::Psh, 9, b"zzz").await;
    raw.upd(9, 1, 1).await;
    raw.send(Cmd::Fin, 9, &[]).await;
    raw.send(Cmd::Syn, 3, &[]).await;
    raw.send(Cmd::Nop, 0, &[]).await;
    raw.send(Cmd::Psh, 3, b"ok").await;
    let mut st = s.accept_stream().await.unwrap();
    settle().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), s.accept_stream())
            .await
            .is_err()
    );
    assert_eq!(s.stats().rx_buffered, 2);
    assert_eq!(read_some(&mut st, 100).await, b"ok");
    let stats = s.stats();
    assert_eq!((stats.rx_buffered, stats.bucket), (0, 4 << 20));
    assert_eq!(stats.nop_in, 1);
    assert!(!s.is_closed());
}

// smux/session.go:412-416,421-430,447-451,493-497,512-514: a bad header stops
// reading; readers and Accept get ErrInvalidProtocol; the session stays open.
#[tokio::test(start_paused = true)]
async fn protocol_errors_end_reading() {
    let cases: [(u8, u8, &[u8]); 6] = [
        (1, Cmd::Psh as u8, b"x"),
        (2, Cmd::Nop as u8, b"x"),
        (2, Cmd::Syn as u8, b"xy"),
        (2, Cmd::Fin as u8, b"x"),
        (2, Cmd::Upd as u8, b"1234"),
        (2, 5, b""),
    ];
    for (version, cmd, payload) in cases {
        let (s, _d, mut raw) = server(cfg());
        raw.send(Cmd::Syn, 3, &[]).await;
        let mut st = s.accept_stream().await.unwrap();
        raw.send_header(version, cmd, 3, payload).await;
        raw.send(Cmd::Psh, 3, b"never").await;
        let mut buf = [0u8; 16];
        let err = st.read(&mut buf).await.unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidData,
            "version {version} cmd {cmd}"
        );
        assert_eq!(err.to_string(), "invalid protocol");
        assert_eq!(s.accept_stream().await.unwrap_err(), Error::InvalidProtocol);
        assert!(!s.is_closed());
        // The send side still works, as Go's does.
        let mut o = s.open_stream().await.unwrap();
        o.write_all(b"out").await.unwrap();
        assert_eq!(raw.next().await, Some((Cmd::Syn, 2, vec![])));
        assert_eq!(raw.next().await, Some((Cmd::Psh, 2, b"out".to_vec())));
    }
}

// smux/session.go:390-399 (no header is read while the bucket is not
// positive), 478-481 (a PSH takes its length), 377-381 (a read gives it back).
#[tokio::test(start_paused = true)]
async fn the_token_bucket_stops_and_restarts_reading() {
    let mut c = cfg();
    c.max_receive_buffer = 10_000;
    c.max_stream_buffer = 10_000;
    let (s, _d, mut raw) = server(c);
    raw.send(Cmd::Syn, 3, &[]).await;
    for _ in 0..10 {
        raw.send(Cmd::Psh, 3, &[7u8; 3000]).await;
    }
    let mut st = s.accept_stream().await.unwrap();
    settle().await;
    // 10000, 7000, 4000, 1000 are positive: four frames are read, and the
    // bucket ends one frame short of empty, as in Go.
    let stats = s.stats();
    assert_eq!((stats.rx_buffered, stats.bucket), (12_000, -2_000));
    // One frame read: the bucket is back to 1000, one more frame comes in.
    assert_eq!(read_some(&mut st, 65536).await.len(), 3000);
    settle().await;
    let stats = s.stats();
    assert_eq!((stats.rx_buffered, stats.bucket), (12_000, -2_000));
    let mut total = 3000;
    while total < 30_000 {
        total += read_some(&mut st, 65536).await.len();
    }
    settle().await;
    assert_eq!(s.stats().bucket, 10_000);
    assert_eq!(s.stats().peak_rx_buffered, 12_000);
}

// smux/stream.go:581-617: the window is the peer's last window less what is
// in flight; frames are cut to it; a peer that acknowledges more than was
// written is ErrConsumed.
#[tokio::test(start_paused = true)]
async fn writes_follow_the_peer_window() {
    let (c, _d, mut raw) = client(cfg());
    let mut st = c.open_stream().await.unwrap();
    assert_eq!(raw.next().await, Some((Cmd::Syn, 3, vec![])));
    assert_eq!(st.stats().peer_window, 262_144);
    raw.upd(3, 0, 10).await;
    settle().await;
    assert_eq!(st.stats().peer_window, 10);
    let w = tokio::spawn(async move {
        st.write_all(&[1u8; 100]).await.unwrap();
        st
    });
    assert_eq!(raw.next().await, Some((Cmd::Psh, 3, vec![1u8; 10])));
    assert_eq!(raw.next_within(Duration::from_millis(100)).await, None);
    raw.upd(3, 10, 50).await;
    assert_eq!(raw.next().await, Some((Cmd::Psh, 3, vec![1u8; 50])));
    raw.upd(3, 60, 1000).await;
    assert_eq!(raw.next().await, Some((Cmd::Psh, 3, vec![1u8; 40])));
    let mut st = w.await.unwrap();
    raw.upd(3, 500, 1000).await;
    settle().await;
    let err = st.write(b"x").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert_eq!(err.to_string(), "peer consumed more than sent");
}

// smux/session.go:142,440-445: with the accept channel full, the reader
// registers one more stream and waits to hand it over.
#[tokio::test(start_paused = true)]
async fn a_full_accept_queue_stops_reading() {
    let mut c = cfg();
    c.accept_backlog = 2;
    let (s, _d, mut raw) = server(c);
    for sid in [3, 5, 7] {
        raw.send(Cmd::Syn, sid, &[]).await;
    }
    raw.send(Cmd::Psh, 3, b"x").await;
    settle().await;
    assert_eq!(s.num_streams(), 3);
    assert_eq!(s.stats().rx_buffered, 0);
    let first = s.accept_stream().await.unwrap();
    settle().await;
    assert_eq!(s.num_streams(), 3);
    assert_eq!(s.stats().rx_buffered, 1);
    assert_eq!(first.id(), 3);
}

// smux/stream.go:644-697,815-833: half-close and close as in Go.
#[tokio::test(start_paused = true)]
async fn close_and_half_close_follow_go() {
    let (c, _d, mut raw) = client(cfg());
    let mut st = c.open_stream().await.unwrap();
    raw.next().await;
    // CloseWrite: a FIN; writes fail; reads go on.
    st.shutdown().await.unwrap();
    assert_eq!(raw.next().await, Some((Cmd::Fin, 3, vec![])));
    assert_eq!(
        st.write(b"x").await.unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    // A second shutdown is not an error here (Go's CloseWrite says ErrClosedPipe).
    st.shutdown().await.unwrap();
    raw.send(Cmd::Psh, 3, b"late").await;
    raw.send(Cmd::Fin, 3, &[]).await;
    settle().await;
    // Both FINs are out: the stream left the session (no UPD for what is
    // read now), but its data is still there to read.
    assert_eq!(c.num_streams(), 0);
    assert_eq!(read_some(&mut st, 100).await, b"late");
    assert_eq!(read_some(&mut st, 100).await, b"");
    assert_eq!(st.close().await, Err(Error::ClosedPipe));
    assert_eq!(raw.next_within(Duration::from_millis(100)).await, None);

    // Close: unread data goes and gives its tokens back; FIN; reads see EOF.
    let mut st = c.open_stream().await.unwrap();
    assert_eq!(raw.next().await, Some((Cmd::Syn, 5, vec![])));
    raw.send(Cmd::Psh, 5, b"abc").await;
    settle().await;
    assert_eq!(c.stats().rx_buffered, 3);
    st.close().await.unwrap();
    assert_eq!(raw.next().await, Some((Cmd::Fin, 5, vec![])));
    assert_eq!(c.stats().rx_buffered, 0);
    assert_eq!(read_some(&mut st, 100).await, b"");
    assert_eq!(
        st.write(b"x").await.unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(st.close().await, Err(Error::ClosedPipe));

    // CloseWrite then Close: two FINs (smux/stream.go:665,694).
    let mut st = c.open_stream().await.unwrap();
    assert_eq!(raw.next().await, Some((Cmd::Syn, 7, vec![])));
    st.shutdown().await.unwrap();
    st.close().await.unwrap();
    assert_eq!(raw.next().await, Some((Cmd::Fin, 7, vec![])));
    assert_eq!(raw.next().await, Some((Cmd::Fin, 7, vec![])));
}

// Go's finalizer Close (smux/session.go:239-241) is Drop here; the session
// ends once every handle is gone.
#[tokio::test(start_paused = true)]
async fn dropping_handles_closes_streams_then_the_session() {
    let (c, d, mut raw) = client(cfg());
    let mut st = c.open_stream().await.unwrap();
    st.write_all(b"bye").await.unwrap();
    drop(st);
    assert_eq!(raw.next().await, Some((Cmd::Syn, 3, vec![])));
    assert_eq!(raw.next().await, Some((Cmd::Psh, 3, b"bye".to_vec())));
    assert_eq!(raw.next().await, Some((Cmd::Fin, 3, vec![])));
    let c2 = c.clone();
    drop(c);
    settle().await;
    assert!(!c2.is_closed());
    drop(c2);
    assert_eq!(d.await.unwrap(), Ok(()));
    assert_eq!(raw.next().await, None);
}

// smux/session.go:260-278: Close ends every stream; buffered data stays
// readable, then EOF (smux/stream.go:302-304).
#[tokio::test(start_paused = true)]
async fn session_close_ends_every_stream() {
    let (s, d, mut raw) = server(cfg());
    raw.send(Cmd::Syn, 3, &[]).await;
    raw.send(Cmd::Psh, 3, b"kept").await;
    let mut st = s.accept_stream().await.unwrap();
    settle().await;
    s.close().unwrap();
    assert_eq!(s.close(), Err(Error::ClosedPipe));
    assert!(s.is_closed());
    assert_eq!(read_some(&mut st, 100).await, b"kept");
    assert_eq!(read_some(&mut st, 100).await, b"");
    assert_eq!(
        st.write(b"x").await.unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
    assert_eq!(st.close().await, Err(Error::ClosedPipe));
    assert_eq!(s.open_stream().await.unwrap_err(), Error::ClosedPipe);
    assert_eq!(s.accept_stream().await.unwrap_err(), Error::ClosedPipe);
    assert_eq!(d.await.unwrap(), Ok(()));
    assert_eq!(raw.next().await, None);
}

// smux/session.go:403-407 with stream.go:451-452: the peer's clean EOF reads
// as EOF on every stream; Accept returns it; Open fails on it.
#[tokio::test(start_paused = true)]
async fn the_peers_eof_reaches_readers_and_acceptors() {
    let (s, _d, mut raw) = server(cfg());
    raw.send(Cmd::Syn, 3, &[]).await;
    let mut st = s.accept_stream().await.unwrap();
    raw.io.shutdown().await.unwrap();
    assert_eq!(read_some(&mut st, 100).await, b"");
    let e = s.accept_stream().await.unwrap_err();
    assert!(e.is_clean_eof(), "{e}");
    assert_eq!(e.to_string(), "EOF");
    assert!(s.open_stream().await.is_err());

    // Mid-frame it is "unexpected EOF", an error for readers.
    let (s, _d, mut raw) = server(cfg());
    raw.send(Cmd::Syn, 3, &[]).await;
    let mut st = s.accept_stream().await.unwrap();
    raw.io
        .write_all(&Header::new(Cmd::Psh, 10, 3).encode())
        .await
        .unwrap();
    raw.io.write_all(b"abc").await.unwrap();
    raw.io.shutdown().await.unwrap();
    let err = st.read(&mut [0u8; 16]).await.unwrap_err();
    assert_eq!(err.to_string(), "unexpected EOF");
}

// Bounded memory: a stream with nothing buffered holds no pool chunk, and a
// quiet session keeps at most pool_retain_bytes.
#[tokio::test(start_paused = true)]
async fn an_idle_stream_holds_no_payload_memory() {
    let (a, b) = tokio::io::duplex(1 << 16);
    let (c, cd) = Session::client(a, cfg()).unwrap();
    let (s, sd) = Session::server(b, cfg()).unwrap();
    tokio::spawn(cd);
    tokio::spawn(sd);
    let mut cs = c.open_stream().await.unwrap();
    let mut ss = s.accept_stream().await.unwrap();
    let data = vec![42u8; 1 << 20];
    let w = tokio::spawn(async move {
        cs.write_all(&data).await.unwrap();
        cs.flush().await.unwrap();
        cs
    });
    let mut got = 0;
    let mut buf = vec![0u8; 32 * 1024];
    while got < 1 << 20 {
        got += ss.read(&mut buf).await.unwrap();
    }
    let cs = w.await.unwrap();
    settle().await;
    for st in [c.stats(), s.stats()] {
        assert_eq!(st.pool_in_use, 0, "{st:?}");
        assert_eq!((st.rx_buffered, st.tx_queued), (0, 0));
        assert!(st.pool_held <= cfg().pool_retain_bytes, "{st:?}");
        assert!(st.peak_pool_in_use > 0);
    }
    assert_eq!(ss.stats().rx_buffered, 0);
    assert_eq!(cs.stats().tx_queued, 0);
}

// open_close_timeout (smux/session.go:40,664-671): an open whose SYN cannot be
// written in time fails with ErrTimeout and leaves nothing behind.
#[tokio::test(start_paused = true)]
async fn an_open_that_cannot_write_times_out() {
    let (a, b) = tokio::io::duplex(64);
    let mut c = cfg();
    c.open_close_timeout = Duration::from_secs(2);
    let (s, d) = Session::client(a, c).unwrap();
    tokio::spawn(d);
    // Fill the pipe: the peer never reads.
    let mut st = s.open_stream().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(100), st.write_all(&[0u8; 4096])).await;
    let t = tokio::time::Instant::now();
    assert_eq!(s.open_stream().await.unwrap_err(), Error::Timeout);
    assert_eq!(t.elapsed(), Duration::from_secs(2));
    assert_eq!(s.num_streams(), 1);
    drop(b);
}

// Bounded memory against tiny frames: Go reads while the bucket is positive
// (smux/session.go:390-399), and each frame the bucket lets in costs this
// port its length plus 2 bytes in the pool. One-byte frames would hold three
// times max_receive_buffer; the reader also stops once the pool holds the
// buffer's worth, and starts again as the stream is read.
#[tokio::test(start_paused = true)]
async fn tiny_frames_hold_no_more_than_the_receive_buffer() {
    let mut c = cfg();
    c.max_receive_buffer = 65_536;
    c.max_stream_buffer = 65_536;
    let (s, _d, mut raw) = server(c);
    raw.send(Cmd::Syn, 3, &[]).await;
    const FRAMES: usize = 50_000;
    for _ in 0..FRAMES {
        raw.send(Cmd::Psh, 3, &[1]).await;
    }
    let mut st = s.accept_stream().await.unwrap();
    settle().await;
    let stats = s.stats();
    assert!(
        stats.pool_in_use <= 65_536 + 2 * 4096,
        "the pool holds {} for a 64 KiB receive buffer: {stats:?}",
        stats.pool_in_use
    );
    assert!(stats.bucket > 0, "{stats:?}");
    // Reading frees it and lets the rest in.
    let mut got = 0;
    while got < FRAMES {
        got += read_some(&mut st, 100).await.len();
    }
    assert_eq!(got, FRAMES);
    assert!(s.stats().peak_pool_in_use <= 65_536 + 2 * 4096);
}

// A parked read gets io.ErrClosedPipe when its stream dies (smux/stream.go
// waitRead: `case <-s.die`); a read after the death gets io.EOF (tryRead).
#[tokio::test(start_paused = true)]
async fn a_parked_read_gets_closed_pipe_when_the_session_dies() {
    let (s, _d, mut raw) = server(cfg());
    raw.send(Cmd::Syn, 3, &[]).await;
    let mut st = s.accept_stream().await.unwrap();
    let reader = tokio::spawn(async move {
        let mut b = [0u8; 16];
        let first = st.read(&mut b).await.map_err(|e| e.to_string());
        let second = st.read(&mut b).await.map_err(|e| e.to_string());
        (first, second)
    });
    settle().await;
    s.close().unwrap();
    let (first, second) = reader.await.unwrap();
    assert_eq!(first, Err("io: read/write on closed pipe".to_owned()));
    assert_eq!(second, Ok(0));
}

// A driver dropped without being run to its end (its task aborted) closes
// the session: no stream waits on a driver that is gone.
#[tokio::test(start_paused = true)]
async fn a_dropped_driver_ends_the_session() {
    let (a, _b) = tokio::io::duplex(1 << 16);
    let (s, d) = Session::server(a, cfg()).unwrap();
    let d = tokio::spawn(d);
    settle().await;
    d.abort();
    let _ = d.await;
    assert!(s.is_closed());
    assert_eq!(s.accept_stream().await.unwrap_err(), Error::ClosedPipe);
}

// Each send buffer must hold one whole frame, or a full frame never fits.
#[test]
fn send_buffers_smaller_than_a_frame_are_refused() {
    let mut c = cfg();
    c.max_stream_send_buffer = c.max_frame_size - 1;
    assert!(c.verify().is_err());
    let mut c = cfg();
    c.max_send_buffer = c.max_frame_size - 1;
    assert!(c.verify().is_err());
    assert!(cfg().verify().is_ok());
}

/// The shipped client says at its first read and then at each 64 KiB what it
/// has read, and where an update still waits for the wire, that one says all.
#[tokio::test(start_paused = true)]
async fn the_shipped_client_says_every_64_kib_what_it_has_read() {
    watchdog();
    let (s, _d, mut raw) = client(Config::client_data(
        HostClass::Constrained,
        VP8CHANNEL_MAX_PAYLOAD,
        true,
    ));
    let mut st = s.open_stream().await.unwrap();
    assert_eq!(raw.next().await, Some((Cmd::Syn, 3, vec![])));
    let frame = vec![7u8; 32 << 10];
    for _ in 0..5 {
        raw.send(Cmd::Psh, 3, &frame).await;
        assert_eq!(read_some(&mut st, 32 << 10).await.len(), 32 << 10);
        settle().await;
    }
    for read in [32u32 << 10, 96 << 10, 160 << 10] {
        let upd = encode_upd(read, 512 << 10).to_vec();
        assert_eq!(raw.next().await, Some((Cmd::Upd, 3, upd)));
    }
    // Eight frames read at once, faster than the wire takes an update.
    for _ in 0..8 {
        raw.send(Cmd::Psh, 3, &frame).await;
    }
    settle().await;
    let mut all = vec![0u8; 8 * (32 << 10)];
    st.read_exact(&mut all).await.unwrap();
    let upd = encode_upd(416 << 10, 512 << 10).to_vec();
    assert_eq!(raw.next().await, Some((Cmd::Upd, 3, upd)));
    assert_eq!(raw.next_within(Duration::from_secs(5)).await, None);
}

/// A stream dropped while its update waits behind a frame that is stuck on the
/// wire: the update goes out, then its FIN, and the stream opened meanwhile
/// has a place of its own.
#[tokio::test(start_paused = true)]
async fn a_stream_dropped_with_its_update_waiting_leaves_its_place_clean() {
    watchdog();
    let (s, _d, mut raw) = client(Config::client_data(
        HostClass::Constrained,
        VP8CHANNEL_MAX_PAYLOAD,
        true,
    ));
    let mut up = s.open_stream().await.unwrap();
    let mut down = s.open_stream().await.unwrap();
    assert_eq!(raw.next().await, Some((Cmd::Syn, 3, vec![])));
    assert_eq!(raw.next().await, Some((Cmd::Syn, 5, vec![])));
    // The peer lets the upload send more than the wire takes: 1 MiB.
    raw.upd(3, 0, 4 << 20).await;
    let filler = tokio::spawn(async move {
        for _ in 0..64 {
            up.write_all(&[1u8; 32 << 10]).await.unwrap();
        }
        up
    });
    settle().await;
    let mut buf = vec![0u8; 32 << 10];
    for _ in 0..2 {
        raw.send(Cmd::Psh, 5, &[2u8; 32 << 10]).await;
        down.read_exact(&mut buf).await.unwrap();
    }
    drop(down);
    let opened = tokio::spawn({
        let s = s.clone();
        async move { s.open_stream().await.unwrap() }
    });
    settle().await;
    // What the peer still sends to the stream that left finds nobody.
    raw.send(Cmd::Psh, 5, &[2u8; 32 << 10]).await;
    let mut seen = Vec::new();
    while seen.len() < 3 {
        let frame = raw.next().await.unwrap();
        if frame.0 != Cmd::Psh {
            seen.push(frame);
        }
    }
    let upd = |sid, read| (Cmd::Upd, sid, encode_upd(read, 512 << 10).to_vec());
    assert_eq!(
        seen,
        [
            upd(5, 64 << 10),
            (Cmd::Fin, 5, vec![]),
            (Cmd::Syn, 7, vec![])
        ]
    );
    let mut third = opened.await.unwrap();
    raw.send(Cmd::Psh, 7, b"x").await;
    let rest = tokio::spawn(async move {
        let mut rest = Vec::new();
        while let Some(frame) = raw.next_within(Duration::from_secs(1)).await {
            if frame.0 != Cmd::Psh {
                rest.push(frame);
            }
        }
        (rest, raw)
    });
    assert_eq!(read_some(&mut third, 32 << 10).await, b"x");
    let (rest, _raw) = rest.await.unwrap();
    assert_eq!(rest, [upd(7, 1)]);
    drop(filler.await.unwrap());
}

/// The updates go on after this side's FIN, and stop with the peer's.
#[tokio::test(start_paused = true)]
async fn the_updates_go_on_after_our_fin_and_stop_with_the_peers() {
    watchdog();
    let (s, _d, mut raw) = client(Config::client_data(
        HostClass::Constrained,
        VP8CHANNEL_MAX_PAYLOAD,
        true,
    ));
    let mut st = s.open_stream().await.unwrap();
    st.write_all(b"?").await.unwrap();
    st.shutdown().await.unwrap();
    let mut buf = vec![0u8; 32 << 10];
    for _ in 0..4 {
        raw.send(Cmd::Psh, 3, &[2u8; 32 << 10]).await;
        st.read_exact(&mut buf).await.unwrap();
        settle().await;
    }
    // Both FINs are out: what is still unread is read without a word.
    for _ in 0..4 {
        raw.send(Cmd::Psh, 3, &[2u8; 32 << 10]).await;
    }
    raw.send(Cmd::Fin, 3, &[]).await;
    settle().await;
    let mut rest = Vec::new();
    st.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest.len(), 128 << 10);
    drop(st);
    let mut out = Vec::new();
    while let Some(frame) = raw.next_within(Duration::from_secs(1)).await {
        out.push(frame);
    }
    let upd = |read| (Cmd::Upd, 3, encode_upd(read, 512 << 10).to_vec());
    assert_eq!(
        out,
        [
            (Cmd::Syn, 3, vec![]),
            (Cmd::Psh, 3, b"?".to_vec()),
            (Cmd::Fin, 3, vec![]),
            upd(32 << 10),
            upd(96 << 10),
        ]
    );
}

/// One way of a path: `rate` Mbit/s, and `one_way` to the other end.
async fn carry(
    mut from: ReadHalf<DuplexStream>,
    mut to: WriteHalf<DuplexStream>,
    rate: f64,
    one_way: Duration,
) {
    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn(async move {
        while let Some((at, bytes)) = rx.recv().await {
            tokio::time::sleep_until(at).await;
            if to.write_all(&bytes).await.is_err() {
                return;
            }
        }
    });
    let mut buf = vec![0u8; 4 << 10];
    let mut free = Instant::now();
    while let Ok(n @ 1..) = from.read(&mut buf).await {
        // The clock's timers end on whole milliseconds, up to two late.
        free = free.max(Instant::now() - Duration::from_millis(2))
            + Duration::from_secs_f64(n as f64 * 8.0 / rate / 1e6);
        tokio::time::sleep_until(free).await;
        if tx.send((free + one_way, buf[..n].to_vec())).is_err() {
            return;
        }
    }
}

/// What one download carries, in Mbit/s, to the shipped client on such a
/// machine over a path of 28 Mbit/s down, `up` Mbit/s up and a round trip of
/// `trip`, beside as many uploads that never pause.
async fn one_download(host: HostClass, trip: Duration, up: f64, uploads: usize) -> f64 {
    const SIZE: usize = 12 << 20;
    let (a, near) = tokio::io::duplex(64 << 10);
    let (b, far) = tokio::io::duplex(64 << 10);
    let ((near_r, near_w), (far_r, far_w)) = (tokio::io::split(near), tokio::io::split(far));
    tokio::spawn(carry(near_r, far_w, up, trip / 2));
    tokio::spawn(carry(far_r, near_w, 28.0, trip / 2));
    let near = Config::client_data(host, VP8CHANNEL_MAX_PAYLOAD, true);
    let exit = Config::data(HostClass::Server, VP8CHANNEL_MAX_PAYLOAD, true);
    let (client, d) = Session::client(a, near).unwrap();
    tokio::spawn(d);
    let (server, d) = Session::server(b, exit).unwrap();
    tokio::spawn(d);
    let mut down = client.open_stream().await.unwrap();
    down.write_all(b"?").await.unwrap();
    let mut source = server.accept_stream().await.unwrap();
    for _ in 0..uploads {
        let mut st = client.open_stream().await.unwrap();
        tokio::spawn(async move { while st.write_all(&[7u8; 32 << 10]).await.is_ok() {} });
        let mut st = server.accept_stream().await.unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 32 << 10];
            while matches!(st.read(&mut buf).await, Ok(1..)) {}
        });
    }
    tokio::spawn(async move {
        // In the pieces a relay reads off its socket, not in whole frames.
        for piece in vec![7u8; SIZE].chunks(20_000) {
            if source.write_all(piece).await.is_err() {
                return;
            }
        }
        let _ = source.close().await;
    });
    // The client's copy buffer (`olc_client::copy::COPY_BUFFER`).
    let (mut read, mut buf, mut began) = (0, vec![0u8; 16 << 10], Instant::now());
    let mut warm = 0;
    while read < SIZE {
        // As the client's copy reads: it waits first, and then it reads.
        let more = async {
            std::future::poll_fn(|cx| down.poll_read_ready(cx)).await;
            down.read(&mut buf).await.unwrap()
        };
        let n = tokio::time::timeout(Duration::from_secs(60), more)
            .await
            .expect("the download stands still");
        assert!(n > 0, "the download ended at {read}");
        read += n;
        // The first windows are the path's length and not its rate.
        if warm == 0 && read >= 2 << 20 {
            (warm, began) = (read, Instant::now());
        }
    }
    (read - warm) as f64 * 8.0 / began.elapsed().as_secs_f64() / 1e6
}

/// A stream may have 512 KiB under way, and what its reader has read counts
/// only once the peer has heard of it. With smux's updates, one each half of
/// the window, the peer's bursts and the updates for them came to wait for one
/// another, and half of it was under way: 16, 11 and 4.7 Mbit/s here, and 4.5
/// in a real room 470 ms away.
#[tokio::test(start_paused = true)]
async fn one_download_has_the_whole_of_its_window_under_way() {
    watchdog();
    for (trip, least) in [(130, 25.0), (190, 18.0), (470, 7.5)] {
        let trip_of = Duration::from_millis(trip);
        let got = one_download(HostClass::Constrained, trip_of, 28.0, 0).await;
        assert!(got > least, "{trip} ms away: {got:.1} Mbit/s");
    }
}

/// A computer has the room in full at that distance too: with a phone's
/// window one download had 6 of the 23 Mbit/s of a real room half a second
/// away.
#[tokio::test(start_paused = true)]
async fn one_download_to_a_computer_fills_a_far_room() {
    watchdog();
    let got = one_download(HostClass::Server, Duration::from_millis(470), 28.0, 0).await;
    assert!(got > 26.0, "{got:.1} Mbit/s");
}

/// Beside uploads on a slow uplink an update waits for the frame on its way
/// out and for no more: not for the turns of the uploads, a frame of 32 KiB
/// each, and no read waits with it. With smux's updates this was 4.3, 4.3 and
/// 15 Mbit/s.
#[tokio::test(start_paused = true)]
async fn a_download_does_not_wait_for_the_uploads_beside_it() {
    watchdog();
    for (up, uploads, least) in [(2.0, 1, 7.5), (2.0, 4, 7.5), (28.0, 4, 25.0)] {
        let trip = Duration::from_millis(100);
        let got = one_download(HostClass::Constrained, trip, up, uploads).await;
        assert!(got > least, "{uploads} uploads at {up}: {got:.1} Mbit/s");
    }
}
