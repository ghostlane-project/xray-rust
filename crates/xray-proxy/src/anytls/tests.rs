use std::{
    collections::VecDeque,
    io::{self, IoSlice},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::timeout,
};
use xray_routing::{Network, Target, TargetAddr};

use super::frame::*;
use super::*;

const PASSWORD: &str = "made-up-anytls-password";
const POLICY: IdlePolicy = IdlePolicy {
    check_interval: Duration::from_secs(30),
    timeout: Duration::from_secs(30),
    min_idle: 0,
};

/// A carrier that keeps every write apart, as TLS makes records of them.
#[derive(Default)]
struct State {
    records: Vec<Vec<u8>>,
    incoming: VecDeque<u8>,
    /// The most a read or a write takes at a time; 0 for no limit.
    read_step: usize,
    write_step: usize,
    /// Writes that are left to wait.
    stalled: bool,
    closed: bool,
    dropped: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
    flushes: usize,
}

#[derive(Clone, Default)]
struct Wire(Arc<Mutex<State>>);

struct End(Wire);

impl Wire {
    fn end(&self) -> End {
        End(self.clone())
    }

    fn serve(&self, bytes: &[u8]) {
        let mut state = self.0.lock().unwrap();
        state.incoming.extend(bytes);
        if let Some(waker) = state.reader.take() {
            waker.wake();
        }
    }

    fn serve_frame(&self, command: u8, stream: u32, data: &[u8]) {
        let mut frame = Vec::new();
        push(&mut frame, command, stream, data);
        self.serve(&frame);
    }

    fn close(&self) {
        let mut state = self.0.lock().unwrap();
        state.closed = true;
        if let Some(waker) = state.reader.take() {
            waker.wake();
        }
    }

    fn records(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().records.clone()
    }

    fn take_records(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.0.lock().unwrap().records)
    }

    fn dropped(&self) -> bool {
        self.0.lock().unwrap().dropped
    }

    fn set(&self, change: impl FnOnce(&mut State)) {
        let mut state = self.0.lock().unwrap();
        change(&mut state);
        for waker in [state.reader.take(), state.writer.take()]
            .into_iter()
            .flatten()
        {
            waker.wake();
        }
    }
}

impl Drop for End {
    fn drop(&mut self) {
        self.0 .0.lock().unwrap().dropped = true;
    }
}

impl AsyncRead for End {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.0 .0.lock().unwrap();
        if state.incoming.is_empty() {
            if state.closed {
                return Poll::Ready(Ok(()));
            }
            state.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let mut length = out.remaining().min(state.incoming.len());
        if state.read_step != 0 {
            length = length.min(state.read_step);
        }
        for byte in state.incoming.drain(..length) {
            out.put_slice(&[byte]);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for End {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(data)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0 .0.lock().unwrap();
        if state.stalled {
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let mut record: Vec<u8> = slices.iter().flat_map(|slice| slice.to_vec()).collect();
        if state.write_step != 0 {
            record.truncate(state.write_step);
        }
        let taken = record.len();
        state.records.push(record);
        Poll::Ready(Ok(taken))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0 .0.lock().unwrap().flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The frames in `bytes`: command, stream and data.
fn frames(mut bytes: &[u8]) -> Vec<(u8, u32, Vec<u8>)> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        let stream = u32::from_be_bytes(bytes[1..5].try_into().unwrap());
        let length = usize::from(u16::from_be_bytes([bytes[5], bytes[6]]));
        frames.push((bytes[0], stream, bytes[7..7 + length].to_vec()));
        bytes = &bytes[7 + length..];
    }
    frames
}

/// The frames of `records` but the waste.
fn sent(records: &[Vec<u8>]) -> Vec<(u8, u32, Vec<u8>)> {
    let mut all = frames(&records.concat());
    all.retain(|frame| frame.0 != CMD_WASTE);
    all
}

fn target() -> Target {
    Target::new(TargetAddr::Domain("example.com".into()), 443, Network::Tcp)
}

fn socks_target() -> Vec<u8> {
    [&[3, 11][..], b"example.com", &[1, 187]].concat()
}

fn client() -> Client<End> {
    Client::new(PASSWORD, POLICY).unwrap()
}

async fn open(client: &Client<End>, wire: &Wire) -> Stream<End> {
    let mut stream = client.open(wire.end(), &target()).unwrap();
    stream.write_all(b"hello").await.unwrap();
    stream.flush().await.unwrap();
    stream
}

async fn read_exact(stream: &mut Stream<End>, length: usize) -> Vec<u8> {
    let mut data = vec![0; length];
    timeout(Duration::from_secs(1), stream.read_exact(&mut data))
        .await
        .expect("data in time")
        .unwrap();
    data
}

async fn read_error(stream: &mut Stream<End>) -> io::Error {
    let mut byte = [0];
    timeout(Duration::from_secs(10), stream.read(&mut byte))
        .await
        .expect("an end in time")
        .expect_err("a failure")
}

#[tokio::test]
async fn a_new_session_sends_the_password_then_its_first_packets_padded() {
    let wire = Wire::default();
    let client = client();
    let mut stream = client.open(wire.end(), &target()).unwrap();
    assert!(
        wire.records().is_empty(),
        "nothing goes before the first write"
    );
    stream.write_all(b"hello").await.unwrap();
    let records = wire.take_records();

    // Packet 0: the password's hash and 30 zero bytes.
    let hash = Sha256::digest(PASSWORD.as_bytes());
    assert_eq!(records[0].len(), 32 + 2 + 30);
    assert_eq!(records[0][..32], hash[..]);
    assert_eq!(records[0][32..34], [0, 30]);
    assert!(records[0][34..].iter().all(|&byte| byte == 0));

    // Packet 1: the settings and the stream's start, in one record of the
    // size line 1 draws. It may draw less than they are, and the rest is a
    // record of its own then.
    let (last, start) = records[1..].split_last().unwrap();
    assert!((100..=400).contains(&start[0].len()), "{}", start[0].len());
    let packet = sent(start);
    let settings = format!(
        "v=2\nclient=xray-rust/{}\npadding-md5={}",
        env!("CARGO_PKG_VERSION"),
        PaddingScheme::default().md5()
    );
    assert_eq!(packet[0], (CMD_SETTINGS, 0, settings.into_bytes()));
    assert_eq!(packet[1], (CMD_SYN, 1, vec![]));
    assert_eq!(packet[2], (CMD_PSH, 1, socks_target()));
    assert_eq!(packet.len(), 3);
    if let [first, rest] = start {
        let whole: usize = packet.iter().map(|frame| 7 + frame.2.len()).sum();
        assert_eq!(first.len() + rest.len(), whole, "no padding behind it");
    } else {
        assert_eq!(start.len(), 1);
    }

    // Packet 2: the first data, under line 2.
    assert!((400..=500).contains(&last.len()), "{}", last.len());
    assert_eq!(
        sent(&records[records.len() - 1..]),
        [(CMD_PSH, 1, b"hello".to_vec())]
    );

    // Packet 3: a record of 9 bytes and the rest.
    stream.write_all(b"again").await.unwrap();
    let records = wire.take_records();
    assert_eq!(records[0].len(), 9);
    assert!((500..=1000).contains(&records[1].len()));
    assert_eq!(sent(&records), [(CMD_PSH, 1, b"again".to_vec())]);
}

#[tokio::test]
async fn a_flush_before_any_data_sends_the_start_of_the_stream() {
    let wire = Wire::default();
    let client = client();
    let mut stream = client.open(wire.end(), &target()).unwrap();
    stream.flush().await.unwrap();
    let all = sent(&wire.take_records()[1..]);
    assert_eq!(
        all.iter().map(|frame| frame.0).collect::<Vec<_>>(),
        [CMD_SETTINGS, CMD_SYN, CMD_PSH]
    );
}

#[tokio::test]
async fn past_the_padded_packets_a_large_write_goes_as_whole_records() {
    let wire = Wire::default();
    let client = client();
    let mut stream = open(&client, &wire).await;
    for _ in 0..8 {
        stream.write_all(b"x").await.unwrap();
    }
    wire.take_records();
    let data: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
    stream.write_all(&data).await.unwrap();
    let records = wire.take_records();
    // Four frames of four records each in one write, then the rest.
    assert_eq!(records[0].len(), 4 * 64 * 1024);
    let got = sent(&records);
    assert!(got.iter().all(|frame| frame.0 == CMD_PSH && frame.1 == 1));
    assert_eq!(got[0].2.len(), 65529);
    let bytes: Vec<u8> = got.into_iter().flat_map(|frame| frame.2).collect();
    assert_eq!(bytes, data);
    assert_eq!(whole_write(131072), 131072 - 14);
    assert_eq!(whole_write(65536), 65529);
    assert_eq!(whole_write(16384), 16377);
    assert_eq!(whole_write(5 * 16384), 5 * 16384 - 14);
    // What a carrier says that fills its socket's segments.
    assert_eq!(whole_write(130144), 130144 - 14);
    assert_eq!(whole_write(8192), 8192);
}

#[tokio::test]
async fn a_carrier_that_takes_a_part_gets_whole_frames_all_the_same() {
    let wire = Wire::default();
    wire.set(|state| state.write_step = 1000);
    let client = client();
    let mut stream = open(&client, &wire).await;
    for _ in 0..8 {
        stream.write_all(b"x").await.unwrap();
    }
    let data: Vec<u8> = (0..150_000).map(|i| (i % 249) as u8).collect();
    stream.write_all(&data).await.unwrap();
    stream.flush().await.unwrap();
    let bytes: Vec<u8> = sent(&wire.records()[1..])
        .into_iter()
        .filter(|frame| frame.0 == CMD_PSH)
        .skip(1)
        .flat_map(|frame| frame.2)
        .collect();
    assert_eq!(bytes, [&b"hello"[..], &b"x".repeat(8), &data].concat());
}

/// What a server sends for stream 1, between what is not for it.
fn mixed(chunks: &[&[u8]]) -> Vec<u8> {
    let mut wire = Vec::new();
    push(&mut wire, CMD_SERVER_SETTINGS, 0, b"v=2");
    push(&mut wire, CMD_SYNACK, 1, &[]);
    for chunk in chunks {
        push(&mut wire, CMD_WASTE, 0, &[0; 100]);
        push(&mut wire, CMD_PSH, 7, b"another stream's");
        push(&mut wire, CMD_PSH, 1, chunk);
        push(&mut wire, CMD_HEART_RESPONSE, 0, &[]);
        push(&mut wire, 200, 1, b"a command of a later version");
    }
    push(&mut wire, CMD_FIN, 1, &[]);
    wire
}

#[tokio::test]
async fn frames_are_taken_apart_however_the_carrier_cuts_them() {
    let large: Vec<u8> = (0..65535).map(|i| (i % 253) as u8).collect();
    let chunks: [&[u8]; 4] = [b"first", &large, b"", b"last"];
    let expected = chunks.concat();
    for (step, room) in [(1, 8192), (3, 1), (7, 7), (0, 65536), (1000, 13), (0, 3)] {
        let wire = Wire::default();
        let client = client();
        let mut stream = open(&client, &wire).await;
        wire.serve(&mixed(&chunks));
        wire.set(|state| state.read_step = step);
        let mut data = Vec::new();
        let mut buffer = vec![0; room];
        loop {
            match timeout(Duration::from_secs(10), stream.read(&mut buffer))
                .await
                .unwrap()
                .unwrap()
            {
                0 => break,
                n => data.extend_from_slice(&buffer[..n]),
            }
        }
        assert!(data == expected, "cut at {step}, read by {room}");
        // The end is told again.
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn a_stream_the_server_closed_leaves_its_session_for_the_next() {
    let wire = Wire::default();
    let client = client();
    let mut stream = open(&client, &wire).await;
    wire.serve_frame(CMD_PSH, 1, b"bye");
    wire.serve_frame(CMD_FIN, 1, &[]);
    assert_eq!(read_exact(&mut stream, 3).await, b"bye");
    assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0);
    // An upload that goes on is taken for a while, and goes nowhere.
    wire.take_records();
    stream.write_all(&[7; 64 * 1024]).await.unwrap();
    stream.flush().await.unwrap();
    assert!(wire.records().is_empty());
    assert_eq!(
        stream.write(b"late").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    drop(stream);
    assert_eq!(client.idle_sessions(), 1);
    let mut next = client.reuse(&target()).unwrap().expect("the idle session");
    assert_eq!(client.idle_sessions(), 0);
    next.write_all(b"two").await.unwrap();
    // No FIN back, and the second stream's start goes with its first data in
    // one packet.
    let records = wire.take_records();
    assert_eq!(
        sent(&records),
        [
            (CMD_SYN, 2, vec![]),
            (CMD_PSH, 2, socks_target()),
            (CMD_PSH, 2, b"two".to_vec()),
        ]
    );
    // What is left of the first stream is not the second's.
    wire.serve_frame(CMD_PSH, 1, b"stale");
    wire.serve_frame(CMD_FIN, 1, &[]);
    wire.serve_frame(CMD_PSH, 2, b"fresh");
    assert_eq!(read_exact(&mut next, 5).await, b"fresh");
}

#[tokio::test]
async fn the_end_of_an_upload_closes_nothing_and_letting_go_sends_fin() {
    let wire = Wire::default();
    let client = client();
    let mut stream = open(&client, &wire).await;
    wire.take_records();
    stream.shutdown().await.unwrap();
    assert!(
        wire.records().is_empty(),
        "a FIN would end the download too"
    );
    assert!(stream.write(b"x").await.is_err());
    wire.serve_frame(CMD_PSH, 1, b"still here");
    assert_eq!(read_exact(&mut stream, 10).await, b"still here");
    drop(stream);
    assert_eq!(client.idle_sessions(), 1);
    // The keeper writes it.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(sent(&wire.records()), [(CMD_FIN, 1, vec![])]);
}

#[tokio::test]
async fn a_stream_that_never_sent_leaves_no_trace() {
    let wire = Wire::default();
    let client = client();
    drop(client.open(wire.end(), &target()).unwrap());
    assert_eq!(client.idle_sessions(), 0);
    assert!(wire.dropped() && wire.records().is_empty());
    let stream = open(&client, &wire).await;
    drop(stream);
    wire.take_records();
    drop(client.reuse(&target()).unwrap().unwrap());
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(client.idle_sessions(), 1);
    assert!(sent(&wire.records()).iter().all(|frame| frame.0 == CMD_FIN));
}

#[tokio::test]
async fn heartbeats_are_answered_by_a_stream_and_by_an_idle_session() {
    let wire = Wire::default();
    let client = client();
    let mut stream = open(&client, &wire).await;
    for _ in 0..8 {
        stream.write_all(b"x").await.unwrap();
    }
    wire.take_records();
    wire.serve_frame(CMD_HEART_REQUEST, 0, &[]);
    wire.serve_frame(CMD_PSH, 1, b".");
    read_exact(&mut stream, 1).await;
    assert_eq!(
        sent(&wire.take_records()),
        [(CMD_HEART_RESPONSE, 0, vec![])]
    );
    drop(stream);
    tokio::time::sleep(Duration::from_millis(20)).await;
    wire.take_records();
    wire.serve_frame(CMD_HEART_REQUEST, 0, &[]);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(sent(&wire.records()), [(CMD_HEART_RESPONSE, 0, vec![])]);
}

#[tokio::test]
async fn a_flood_of_heartbeats_queues_a_bounded_answer() {
    let wire = Wire::default();
    let client = client();
    let mut stream = open(&client, &wire).await;
    for _ in 0..8 {
        stream.write_all(b"x").await.unwrap();
    }
    wire.take_records();
    wire.set(|state| state.stalled = true);
    let mut flood = Vec::new();
    for _ in 0..10_000 {
        push(&mut flood, CMD_HEART_REQUEST, 0, &[]);
    }
    push(&mut flood, CMD_PSH, 1, b".");
    wire.serve(&flood);
    read_exact(&mut stream, 1).await;
    wire.set(|state| state.stalled = false);
    stream.flush().await.unwrap();
    let bytes: usize = wire.records().iter().map(Vec::len).sum();
    assert!(bytes <= 1024 + 7, "{bytes} bytes of answers");
}

#[tokio::test]
async fn a_refused_stream_fails_with_the_servers_reason() {
    let wire = Wire::default();
    let client = client();
    let mut stream = open(&client, &wire).await;
    wire.serve_frame(CMD_SYNACK, 1, b"connection\nrefused");
    let error = read_error(&mut stream).await;
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    assert!(error.to_string().ends_with("connection refused"), "{error}");
    assert!(stream.write(b"x").await.is_err());
    // The session itself is sound.
    drop(stream);
    assert_eq!(client.idle_sessions(), 1);
}

#[tokio::test]
async fn an_alert_ends_the_session_after_the_data_before_it() {
    let wire = Wire::default();
    let client = client();
    let mut stream = open(&client, &wire).await;
    let mut bytes = Vec::new();
    push(&mut bytes, CMD_PSH, 1, b"last words");
    push(&mut bytes, CMD_ALERT, 0, &[b'!'; 65535]);
    push(&mut bytes, CMD_PSH, 1, b"after");
    wire.serve(&bytes);
    assert_eq!(read_exact(&mut stream, 10).await, b"last words");
    let error = read_error(&mut stream).await;
    let text = error.to_string();
    assert!(text.starts_with("AnyTLS server alert: !"), "{text}");
    assert!(text.len() < 300, "{} bytes of alert kept", text.len());
    assert!(stream.write(b"x").await.is_err());
    drop(stream);
    assert_eq!(client.idle_sessions(), 0);
    assert!(wire.dropped());
}

#[tokio::test]
async fn a_server_that_closes_is_a_failure_not_an_end() {
    let wire = Wire::default();
    let client = client();
    let mut stream = open(&client, &wire).await;
    wire.serve(&[CMD_PSH, 0, 0, 0, 1, 0, 9, b'h']);
    wire.close();
    assert_eq!(read_exact(&mut stream, 1).await, b"h");
    assert_eq!(
        read_error(&mut stream).await.kind(),
        io::ErrorKind::UnexpectedEof
    );
    drop(stream);
    assert_eq!(client.idle_sessions(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_reused_session_that_gets_no_synack_is_dead() {
    for (settings, dies) in [(Some(&b"v=2"[..]), true), (None, false)] {
        let wire = Wire::default();
        let client = client();
        let mut stream = open(&client, &wire).await;
        if let Some(settings) = settings {
            wire.serve_frame(CMD_SERVER_SETTINGS, 0, settings);
        }
        wire.serve_frame(CMD_PSH, 1, b".");
        read_exact(&mut stream, 1).await;
        drop(stream);
        let mut next = client.reuse(&target()).unwrap().unwrap();
        next.write_all(b"two").await.unwrap();
        let mut byte = [0];
        let answered = timeout(SYNACK_WAIT * 3, next.read(&mut byte)).await;
        if dies {
            let error = answered.expect("within the deadline").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            drop(next);
            assert_eq!(client.idle_sessions(), 0);
        } else {
            assert!(answered.is_err(), "version 1 sends no SYNACK");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_synack_or_data_in_time_ends_the_wait() {
    for command in [CMD_SYNACK, CMD_PSH] {
        let wire = Wire::default();
        let client = client();
        let mut stream = open(&client, &wire).await;
        wire.serve_frame(CMD_SERVER_SETTINGS, 0, b"v=2");
        wire.serve_frame(CMD_PSH, 1, b".");
        read_exact(&mut stream, 1).await;
        drop(stream);
        let mut next = client.reuse(&target()).unwrap().unwrap();
        next.write_all(b"two").await.unwrap();
        wire.serve_frame(command, 2, if command == CMD_PSH { b"!" } else { b"" });
        let mut byte = [0];
        if command == CMD_PSH {
            read_exact(&mut next, 1).await;
        }
        assert!(timeout(SYNACK_WAIT * 3, next.read(&mut byte))
            .await
            .is_err());
    }
}

/// A session whose first stream has ended, on a server of protocol version 2.
async fn used_once(client: &Client<End>, wire: &Wire) {
    let mut stream = open(client, wire).await;
    wire.serve_frame(CMD_SERVER_SETTINGS, 0, b"v=2");
    wire.serve_frame(CMD_PSH, 1, b".");
    read_exact(&mut stream, 1).await;
}

#[tokio::test(start_paused = true)]
async fn a_read_that_waited_before_the_stream_was_sent_is_told_of_a_dead_session() {
    let wire = Wire::default();
    let client = client();
    used_once(&client, &wire).await;
    let next = client.reuse(&target()).unwrap().unwrap();
    let (mut reader, mut writer) = tokio::io::split(next);
    let reading = tokio::spawn(async move { reader.read(&mut [0; 8]).await });
    tokio::time::sleep(Duration::from_millis(1)).await;
    writer.write_all(b"two").await.unwrap();
    let error = timeout(SYNACK_WAIT * 3, reading)
        .await
        .expect("within the deadline")
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

/// What the server still had to send of the stream before comes ahead of its
/// answer to the next one, and takes a slow network longer than the wait.
#[tokio::test(start_paused = true)]
async fn data_of_the_stream_before_shows_the_session_alive() {
    let wire = Wire::default();
    let client = client();
    used_once(&client, &wire).await;
    let next = client.reuse(&target()).unwrap().unwrap();
    let (mut reader, mut writer) = tokio::io::split(next);
    writer.write_all(b"two").await.unwrap();
    let reading = tokio::spawn(async move {
        let mut data = [0; 5];
        reader.read_exact(&mut data).await.map(|_| data)
    });
    for _ in 0..4 {
        tokio::time::sleep(SYNACK_WAIT * 3 / 5).await;
        wire.serve_frame(CMD_PSH, 1, b"left over");
    }
    wire.serve_frame(CMD_SYNACK, 2, b"");
    wire.serve_frame(CMD_PSH, 2, b"fresh");
    assert_eq!(&reading.await.unwrap().unwrap(), b"fresh");
}

#[tokio::test]
async fn a_scheme_from_the_server_is_the_next_sessions() {
    let first = Wire::default();
    let client = client();
    let mut stream = open(&client, &first).await;
    let scheme = b"stop=3\n0=50-50\n1=1000-1000\n2=600-600";
    let md5 = PaddingScheme::parse(scheme).unwrap().md5().to_owned();
    first.serve_frame(CMD_UPDATE_PADDING_SCHEME, 0, scheme);
    first.serve_frame(CMD_PSH, 1, b".");
    read_exact(&mut stream, 1).await;
    assert_eq!(client.scheme_md5(), md5);
    // The session that got it goes on as it was: packet 3 is still the
    // default scheme's `9-9,500-1000`, where the new one would send it bare.
    first.take_records();
    stream.write_all(b"x").await.unwrap();
    stream.flush().await.unwrap();
    let records = first.records();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].len(), 8);
    assert!((507..=1007).contains(&records[1].len()));

    let second = Wire::default();
    let mut other = open(&client, &second).await;
    let records = second.records();
    assert_eq!(
        records.iter().map(Vec::len).collect::<Vec<_>>(),
        [32 + 2 + 50, 1000, 600]
    );
    assert!(String::from_utf8_lossy(&sent(&records[1..2])[0].2).ends_with(&md5));

    // One that does not parse changes nothing.
    second.serve_frame(CMD_UPDATE_PADDING_SCHEME, 0, b"stop=99999");
    second.serve_frame(CMD_PSH, 1, b".");
    read_exact(&mut other, 1).await;
    assert_eq!(client.scheme_md5(), md5);
}

/// Sessions on wires of their own, all idle: opened in order.
async fn idle(client: &Client<End>, count: usize) -> Vec<Wire> {
    let wires: Vec<Wire> = (0..count).map(|_| Wire::default()).collect();
    let mut streams = Vec::new();
    for wire in &wires {
        streams.push(open(client, wire).await);
    }
    // Returned oldest last: the order of return is not the order of choice.
    while let Some(stream) = streams.pop() {
        drop(stream);
    }
    assert_eq!(client.idle_sessions(), count.min(MAX_IDLE_SESSIONS));
    wires
}

#[tokio::test]
async fn the_newest_idle_session_is_taken_first() {
    let client = client();
    let wires = idle(&client, 3).await;
    for wire in [&wires[2], &wires[1], &wires[0]] {
        wire.take_records();
        let mut stream = client.reuse(&target()).unwrap().unwrap();
        stream.write_all(b"x").await.unwrap();
        assert!(!wire.records().is_empty());
        std::mem::forget(stream);
    }
    assert!(client.reuse(&target()).unwrap().is_none());
}

#[tokio::test]
async fn an_idle_session_the_server_closed_is_not_taken() {
    let client = client();
    let wires = idle(&client, 2).await;
    wires[1].close();
    wires[0].take_records();
    let mut stream = client.reuse(&target()).unwrap().unwrap();
    stream.write_all(b"x").await.unwrap();
    assert!(!wires[0].records().is_empty());
    assert!(wires[1].dropped());
}

#[tokio::test(start_paused = true)]
async fn idle_sessions_go_after_their_time_but_the_newest_min_idle() {
    let client = Client::new(
        PASSWORD,
        IdlePolicy {
            check_interval: Duration::from_secs(10),
            timeout: Duration::from_secs(25),
            min_idle: 1,
        },
    )
    .unwrap();
    let wires = idle(&client, 3).await;
    tokio::time::sleep(Duration::from_secs(21)).await;
    assert_eq!(client.idle_sessions(), 3, "not yet");
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(client.idle_sessions(), 1);
    assert_eq!(
        wires.iter().map(Wire::dropped).collect::<Vec<_>>(),
        [true, true, false]
    );
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(client.idle_sessions(), 1, "min_idle stays");
}

#[tokio::test(start_paused = true)]
async fn with_no_min_idle_every_session_goes_and_the_keeper_returns() {
    let client = client();
    let wires = idle(&client, 2).await;
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!(client.idle_sessions(), 0);
    assert!(wires.iter().all(Wire::dropped));
    // The next one gets a keeper again.
    let wires = idle(&client, 1).await;
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert!(wires[0].dropped());
}

#[tokio::test]
async fn an_idle_session_that_dies_or_alerts_is_dropped() {
    let client = client();
    let wires = idle(&client, 3).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    wires[0].close();
    wires[1].serve_frame(CMD_ALERT, 0, b"go away");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(client.idle_sessions(), 1);
    assert!(wires[0].dropped() && wires[1].dropped() && !wires[2].dropped());
}

#[tokio::test]
async fn a_new_network_or_a_close_drops_the_idle_and_keeps_none_in_use() {
    let client = client();
    let wires = idle(&client, 2).await;
    let in_use = Wire::default();
    let stream = open(&client, &in_use).await;
    client.retire();
    assert_eq!(client.idle_sessions(), 0);
    assert!(wires.iter().all(Wire::dropped));
    drop(stream);
    assert_eq!(client.idle_sessions(), 0);
    assert!(in_use.dropped());

    let wires = idle(&client, 2).await;
    let in_use = Wire::default();
    let stream = open(&client, &in_use).await;
    client.close();
    timeout(Duration::from_secs(1), client.join())
        .await
        .unwrap();
    assert!(wires.iter().all(Wire::dropped));
    drop(stream);
    assert!(in_use.dropped());
    assert_eq!(client.idle_sessions(), 0);
}

#[tokio::test]
async fn the_idle_sessions_are_bounded() {
    let client = client();
    let wires = idle(&client, MAX_IDLE_SESSIONS + 3).await;
    // The oldest go.
    assert!(wires[..3].iter().all(Wire::dropped));
    assert!(!wires[3..].iter().any(Wire::dropped));
}

#[test]
fn the_password_is_bounded_and_never_shown() {
    assert_eq!(
        Client::<End>::new("", POLICY).unwrap_err(),
        WireError::PasswordLength
    );
    assert!(Client::<End>::new(&"x".repeat(4097), POLICY).is_err());
    let client = Client::<End>::new(PASSWORD, POLICY).unwrap();
    assert!(!format!("{client:?}").contains(PASSWORD));
}
