//! Xray's WebSocket transport: an RFC 6455 client over the secured stream.
//!
//! Xray dials through gorilla/websocket, which builds the handshake as an
//! ordinary `http.Request` and writes it with `req.Write` — the same Go
//! serialization the rest of this module reproduces. Four headers come from
//! gorilla itself (`Upgrade`, `Connection`, `Sec-WebSocket-Key`,
//! `Sec-WebSocket-Version`), the browser-masquerade block and the config's own
//! headers come from `wsSettings.GetRequestHeader()`.
//!
//! # Early data
//!
//! With `?ed=N` in the path, nothing touches the network until the layer above
//! makes its first write. If that write fits in `N` bytes it travels inside
//! `Sec-WebSocket-Protocol` as unpadded base64url and no frame is sent for it;
//! if it does not fit, early data is dropped for the whole connection rather
//! than truncated. The boundary is inclusive. Note that two base64 variants
//! appear in one handshake: `Sec-WebSocket-Key` is standard base64 *with*
//! padding, early data is base64url *without* — easy to get backwards.
//!
//! # Response validation
//!
//! Looser than HTTPUpgrade's, because gorilla is looser: the status *code* is
//! compared but not the reason phrase, `Upgrade` and `Connection` are matched
//! as token lists rather than exact strings, and `Sec-WebSocket-Accept` must
//! equal the RFC's digest of the key we sent.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;

use rand::{rngs::OsRng, RngCore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{interval_at, Instant, Interval, MissedTickBehavior};

use super::http_headers::{websocket_request_target, write_upgrade_request};
use super::websocket_frame::{
    encode_client_frame, encode_frame, payload_of, FrameDecoder, FrameEvent, OPCODE_CLOSE,
    OPCODE_PING, OPCODE_PONG,
};
use super::{apply_masquerade, serialize_request, HeaderMap};
use crate::{BoxedTransportStream, TransportError, TransportStream};

const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_RESPONSE_HEAD: usize = 64 * 1024;
/// How much is read at once where a frame's head is due. A control frame fits
/// whole, and most small messages do. What a longer message brings beyond it
/// goes straight into the caller's buffer.
const READ_AHEAD: usize = 512;

/// `websocket.CloseNormalClosure` with no reason text.
const CLOSE_NORMAL: u16 = 1000;

/// The headers gorilla writes itself. A config that also sets one makes
/// gorilla fail the dial with "duplicate header not allowed", so it fails here
/// too rather than silently sending something Xray never would.
const GORILLA_OWNED_HEADERS: &[&str] = &[
    "Upgrade",
    "Connection",
    "Sec-Websocket-Key",
    "Sec-Websocket-Version",
    "Sec-Websocket-Extensions",
];

const STANDARD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64_encode(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let bits = (u32::from(chunk[0]) << 16)
            | (chunk.get(1).copied().map_or(0, u32::from) << 8)
            | chunk.get(2).copied().map_or(0, u32::from);
        let symbols = chunk.len() + 1;
        for index in 0..symbols {
            let shift = 18 - index * 6;
            out.push(alphabet[((bits >> shift) & 0x3f) as usize] as char);
        }
        if pad {
            for _ in symbols..4 {
                out.push('=');
            }
        }
    }
    out
}

/// `base64(SHA1(key + GUID))`, the RFC 6455 accept-key derivation.
///
/// Standard base64 with padding here — unlike early data, which is base64url
/// without.
pub fn accept_key_for(client_key: &str) -> String {
    use sha1::{Digest, Sha1};

    let mut hasher = Sha1::new();
    hasher.update(client_key.as_bytes());
    hasher.update(WEBSOCKET_GUID.as_bytes());
    base64_encode(&hasher.finalize(), STANDARD_ALPHABET, true)
}

/// Base64url without padding, matching Xray's `base64.RawURLEncoding`.
pub fn encode_early_data(payload: &[u8]) -> String {
    base64_encode(payload, URL_ALPHABET, false)
}

/// Everything the WebSocket dial needs, resolved from config plus the security
/// layer's server name.
#[derive(Debug, Clone)]
pub struct WebSocketConfig {
    /// Normalized path, possibly carrying a real query string. Unlike
    /// HTTPUpgrade, `?` is **not** escaped here.
    pub path: String,
    /// `Host` header: config `host`, else the TLS server name, else the
    /// destination address. Never carries a port.
    pub host: String,
    pub headers: Vec<(String, String)>,
    /// From `?ed=N`. Zero disables early data entirely.
    pub early_data_bytes: u32,
    /// Seconds between client pings; zero means no keepalive.
    pub heartbeat_period_secs: u32,
}

pub async fn connect_websocket(
    mut stream: BoxedTransportStream,
    config: &WebSocketConfig,
) -> Result<BoxedTransportStream, TransportError> {
    // Xray's server has 4 KiB for what goes into a frame.
    stream.expect_small_pieces();
    if config.early_data_bytes == 0 {
        let ready = handshake(stream, config.clone(), None).await?;
        return Ok(Box::new(ready));
    }

    Ok(Box::new(DeferredWebSocketStream::new(
        stream,
        config.clone(),
    )))
}

async fn handshake(
    mut stream: BoxedTransportStream,
    config: WebSocketConfig,
    early_data: Option<Vec<u8>>,
) -> Result<WebSocketStream, TransportError> {
    let leftover = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        exchange(&mut stream, &config, early_data.as_deref()),
    )
    .await
    .map_err(|_| {
        TransportError::WebSocketProtocol("handshake timed out after 8 seconds".to_owned())
    })??;

    Ok(WebSocketStream::new(
        stream,
        leftover,
        config.heartbeat_period_secs,
    ))
}

/// Writes the handshake and validates the response, returning any bytes that
/// arrived behind it.
async fn exchange(
    stream: &mut BoxedTransportStream,
    config: &WebSocketConfig,
    early_data: Option<&[u8]>,
) -> Result<Vec<u8>, TransportError> {
    let mut headers = HeaderMap::new();
    for (key, value) in &config.headers {
        if GORILLA_OWNED_HEADERS
            .iter()
            .any(|owned| owned.eq_ignore_ascii_case(key))
        {
            return Err(TransportError::WebSocketProtocol(format!(
                "duplicate header not allowed: {key}"
            )));
        }
        headers.set(key, value);
    }
    apply_masquerade(&mut headers, "ws");

    let key = client_key();
    headers.set("Upgrade", "websocket");
    headers.set("Connection", "Upgrade");
    headers.set("Sec-WebSocket-Key", &key);
    headers.set("Sec-WebSocket-Version", "13");
    if let Some(early_data) = early_data {
        headers.set("Sec-WebSocket-Protocol", &encode_early_data(early_data));
    }

    let target = websocket_request_target(&config.path)
        .map_err(|error| TransportError::WebSocketProtocol(error.to_owned()))?;
    let request = serialize_request("GET", &target, &config.host, &headers);
    write_upgrade_request(stream, &request)
        .await
        .map_err(TransportError::Tcp)?;

    read_and_validate_response(stream, &key).await
}

/// 16 random bytes in standard base64, as RFC 6455 §4.1 requires.
pub(super) fn client_key() -> String {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    base64_encode(&nonce, STANDARD_ALPHABET, true)
}

async fn read_and_validate_response(
    stream: &mut BoxedTransportStream,
    sent_key: &str,
) -> Result<Vec<u8>, TransportError> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let header_end = loop {
        let read = stream.read(&mut chunk).await.map_err(TransportError::Tcp)?;
        if read == 0 {
            return Err(TransportError::WebSocketProtocol(
                "connection closed before the handshake response".to_owned(),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position;
        }
        if buffer.len() > MAX_RESPONSE_HEAD {
            return Err(TransportError::WebSocketProtocol(
                "handshake response headers exceeded 64 KiB".to_owned(),
            ));
        }
    };

    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.split("\r\n");

    // gorilla compares `resp.StatusCode != 101` and never looks at the reason
    // phrase, so neither do we.
    let status = lines.next().unwrap_or_default();
    let code = status
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok());
    if code != Some(101) {
        return Err(TransportError::WebSocketProtocol(format!(
            "handshake was answered with `{status}`"
        )));
    }

    let mut upgrade_ok = false;
    let mut connection_ok = false;
    let mut accept = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            upgrade_ok |= token_list_contains(value, "websocket");
        } else if name.eq_ignore_ascii_case("connection") {
            connection_ok |= token_list_contains(value, "upgrade");
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") && accept.is_none() {
            accept = Some(value.to_owned());
        }
    }

    if !upgrade_ok {
        return Err(TransportError::WebSocketProtocol(
            "response Upgrade does not list `websocket`".to_owned(),
        ));
    }
    if !connection_ok {
        return Err(TransportError::WebSocketProtocol(
            "response Connection does not list `upgrade`".to_owned(),
        ));
    }
    if accept.as_deref() != Some(accept_key_for(sent_key).as_str()) {
        return Err(TransportError::WebSocketProtocol(
            "Sec-WebSocket-Accept does not match the key we sent".to_owned(),
        ));
    }

    Ok(buffer[header_end + 4..].to_vec())
}

/// gorilla's `tokenListContainsValue`: a comma-separated list, compared
/// case-insensitively. This is where WebSocket is laxer than HTTPUpgrade,
/// which demands the whole header equal one token.
fn token_list_contains(header: &str, wanted: &str) -> bool {
    header
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case(wanted))
}

// ---- The framed stream ------------------------------------------------------

pub(crate) struct WebSocketStream {
    inner: BoxedTransportStream,
    decoder: FrameDecoder,
    /// What is left of the payload of the data frame being read.
    payload_left: u64,
    /// Read and not looked at yet, from `ahead_pos` on.
    ahead: Vec<u8>,
    ahead_pos: usize,
    /// Encoded frames not yet written to the socket.
    out: Vec<u8>,
    out_pos: usize,
    /// What the last ping carried that came while `out` waited. Its pong goes
    /// behind that; the pings before it need none (RFC 6455 §5.5.3).
    pinged: Option<Vec<u8>>,
    /// The task whose write, flush or shutdown waits for the connection.
    writer: Option<Waker>,
    heartbeat: Option<Interval>,
    peer_closed: bool,
    close_queued: bool,
}

impl WebSocketStream {
    fn new(inner: BoxedTransportStream, leftover: Vec<u8>, heartbeat_period_secs: u32) -> Self {
        // Xray sleeps one period *before* its first ping, so the interval must
        // not fire immediately the way `tokio::time::interval` would. Tying it
        // to the stream instead of a spawned task also means it cannot outlive
        // the connection, which Xray's goroutine does by up to one period.
        let heartbeat = (heartbeat_period_secs > 0).then(|| {
            let period = Duration::from_secs(u64::from(heartbeat_period_secs));
            let mut interval = interval_at(Instant::now() + period, period);
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            interval
        });

        Self {
            inner,
            decoder: FrameDecoder::new(),
            payload_left: 0,
            ahead: leftover,
            ahead_pos: 0,
            out: Vec::new(),
            out_pos: 0,
            pinged: None,
            writer: None,
            heartbeat,
            peer_closed: false,
            close_queued: false,
        }
    }

    /// Reads the payload of the data frame at hand: what was read ahead of it
    /// first, then from the connection into `output` itself.
    fn poll_payload(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let room = output.remaining();
        let left = usize::try_from(self.payload_left).unwrap_or(usize::MAX);
        let ahead = &self.ahead[self.ahead_pos..];
        let taken = if ahead.is_empty() {
            // Over the payload's end where there is room, so that the next
            // frame's head needs no read of its own.
            let room = room.min(left.saturating_add(READ_AHEAD));
            let mut into = ReadBuf::new(output.initialize_unfilled_to(room));
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut into))?;
            let read = into.filled();
            if read.is_empty() {
                return Poll::Ready(Err(ended_without_a_close()));
            }
            let taken = read.len().min(left);
            self.ahead.clear();
            self.ahead.extend_from_slice(&read[taken..]);
            self.ahead_pos = 0;
            output.advance(taken);
            taken
        } else {
            let taken = ahead.len().min(left).min(room);
            output.put_slice(&ahead[..taken]);
            self.ahead_pos += taken;
            taken
        };
        self.payload_left -= taken as u64;
        Poll::Ready(Ok(()))
    }

    /// Reads on behind the bytes at hand, which are part of a head or of a
    /// control frame, or none.
    fn poll_read_ahead(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.ahead.drain(..self.ahead_pos);
        self.ahead_pos = 0;
        let held = self.ahead.len();
        debug_assert!(held < READ_AHEAD, "a frame's head is not {held} bytes long");

        self.ahead.resize(READ_AHEAD, 0);
        // What came along with the answer to the handshake may have been more.
        self.ahead.shrink_to(READ_AHEAD);
        let mut into = ReadBuf::new(&mut self.ahead[held..]);
        let result = Pin::new(&mut self.inner).poll_read(cx, &mut into);
        let read = into.filled().len();
        self.ahead.truncate(held + read);
        ready!(result)?;
        if read == 0 {
            return Poll::Ready(Err(ended_without_a_close()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.out_pos < self.out.len() {
                // Nothing is sent twice of a frame, so the carrier may seal it
                // where it is, with the byte of room behind it.
                let len = self.out.len() - self.out_pos;
                self.out.push(0);
                let out = &mut self.out[self.out_pos..];
                let written = Pin::new(&mut *self.inner).poll_write_in_place(cx, out, len);
                self.out.pop();
                let written = ready!(written)?;
                if written == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.out_pos += written;
            }

            // Dropped, not cleared: a data write encodes into a buffer of its
            // own, so kept capacity would only idle with the flow beside the
            // records a TLS session sealed from it, as large as the last write.
            // A control frame allocates its few bytes again.
            self.out = Vec::new();
            self.out_pos = 0;
            match self.pinged.take() {
                // Nothing follows our close frame.
                Some(payload) if !self.close_queued => {
                    encode_frame(&mut self.out, OPCODE_PONG, &payload);
                }
                _ => return Poll::Ready(Ok(())),
            }
        }
    }

    /// [`poll_flush_out`](Self::poll_flush_out) for the read side. The two
    /// sides may be two tasks', and the connection wakes the last one that
    /// wanted to write: while the write side waits, that stays the one, and
    /// it hears of what this wrote for it.
    fn poll_flush_out_by_reader(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.out.is_empty() && self.pinged.is_none() {
            return Poll::Ready(Ok(()));
        }
        let Some(writer) = self.writer.take() else {
            return self.poll_flush_out(cx);
        };
        let flushed = self.poll_flush_out(&mut Context::from_waker(&writer));
        if flushed.is_ready() {
            writer.wake();
        } else {
            self.writer = Some(writer);
        }
        flushed
    }

    /// Notes whether the write side of `cx` waits, from what a poll of it
    /// returns.
    fn written<T>(&mut self, cx: &Context<'_>, polled: Poll<T>) -> Poll<T> {
        self.writer = polled.is_pending().then(|| cx.waker().clone());
        polled
    }

    /// Queues a ping for every period that has elapsed. Empty payload, as
    /// Xray's `WriteControl(PingMessage, []byte{}, ...)` sends.
    fn queue_due_pings(&mut self, cx: &mut Context<'_>) {
        let Some(interval) = self.heartbeat.as_mut() else {
            return;
        };
        while interval.poll_tick(cx).is_ready() {
            encode_frame(&mut self.out, OPCODE_PING, &[]);
        }
    }
}

impl AsyncRead for WebSocketStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        // Control frames the read path itself produced -- pongs, and pings the
        // keepalive is due to send -- ride out on whichever poll notices them.
        this.queue_due_pings(cx);
        if let Poll::Ready(Err(error)) = this.poll_flush_out_by_reader(cx) {
            return Poll::Ready(Err(error));
        }

        loop {
            if this.payload_left > 0 {
                return this.poll_payload(cx, output);
            }
            if this.peer_closed {
                return Poll::Ready(Ok(()));
            }

            let mut ahead = &this.ahead[this.ahead_pos..];
            let event = this
                .decoder
                .next_event(&mut ahead)
                .map_err(protocol_io_error)?;
            this.ahead_pos = this.ahead.len() - ahead.len();
            match event {
                Some(FrameEvent::Payload(length)) => {
                    this.payload_left = length;
                    continue;
                }
                Some(FrameEvent::Pong(payload)) => {
                    this.pinged = Some(payload);
                    if let Poll::Ready(Err(error)) = this.poll_flush_out_by_reader(cx) {
                        return Poll::Ready(Err(error));
                    }
                    continue;
                }
                Some(FrameEvent::Close) => {
                    this.peer_closed = true;
                    return Poll::Ready(Ok(()));
                }
                None => ready!(this.poll_read_ahead(cx))?,
            }
        }
    }
}

/// The connection ended with no close frame. Gorilla reports this as close
/// 1006, and Xray keeps the error. A close frame already taken stays a clean
/// end, including when that peer then drops.
fn ended_without_a_close() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "WebSocket connection closed without a close frame",
    )
}

impl AsyncWrite for WebSocketStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Anything already queued goes first, so a frame is never interleaved
        // with a half-written one.
        let flushed = this.poll_flush_out(cx);
        ready!(this.written(cx, flushed))?;

        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }

        this.out = encode_client_frame(input);
        this.out_pos = 0;
        if let Poll::Ready(Err(error)) = this.poll_flush_out(cx) {
            return Poll::Ready(Err(error));
        }

        // The frame is ours now; whatever is left drains on the next poll.
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = match this.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        };
        this.written(cx, flushed)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Xray writes a close frame before closing the socket, so a peer sees
        // 1000 rather than a bare FIN.
        if !this.close_queued {
            encode_frame(&mut this.out, OPCODE_CLOSE, &CLOSE_NORMAL.to_be_bytes());
            this.close_queued = true;
        }

        let closed = match this.poll_flush_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        };
        this.written(cx, closed)
    }
}

impl TransportStream for WebSocketStream {
    fn whole_write(&self, most: usize) -> usize {
        payload_of(self.inner.whole_write(most))
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

// ---- The deferred dial, for `ed > 0` ----------------------------------------

enum DeferredState {
    /// Nothing has touched the network yet.
    Waiting(Box<(BoxedTransportStream, WebSocketConfig)>),
    /// The first write was copied into owned state and accepted; the task now
    /// completes the handshake and, when it exceeded the ED budget, sends it
    /// as the first frame before handing the stream back.
    Dialing(tokio::task::JoinHandle<Result<WebSocketStream, TransportError>>),
    Ready(Box<WebSocketStream>),
    Failed,
}

/// Holds the connection unopened until the layer above writes.
///
/// Xray's `delayDialConn` does the same, and blocks reads until that write
/// happens. VLESS always writes its request header first, so the block is
/// theoretical — but it is reproduced rather than papered over, because
/// dialing early would put a handshake on the wire that carries no early data
/// and defeat the setting.
pub(crate) struct DeferredWebSocketStream {
    state: DeferredState,
    parked_reader: Option<Waker>,
}

impl DeferredWebSocketStream {
    fn new(stream: BoxedTransportStream, config: WebSocketConfig) -> Self {
        Self {
            state: DeferredState::Waiting(Box::new((stream, config))),
            parked_reader: None,
        }
    }

    fn start_handshake(&mut self, input: &[u8]) -> usize {
        let DeferredState::Waiting(held) =
            std::mem::replace(&mut self.state, DeferredState::Failed)
        else {
            unreachable!("start_handshake requires the Waiting state")
        };
        let (stream, config) = *held;

        // Xray truncates nothing: a first write past the budget disables early
        // data for the whole connection. Either way, take ownership before
        // reporting the bytes as accepted, which is what makes cancellation
        // safe under AsyncWrite's contract.
        let budget = config.early_data_bytes as usize;
        let early = (input.len() <= budget).then(|| input.to_vec());
        let framed = early.is_none().then(|| input.to_vec());
        let accepted = input.len();

        self.state = DeferredState::Dialing(tokio::spawn(async move {
            let mut ready = handshake(stream, config, early).await?;
            if let Some(payload) = framed {
                ready
                    .write_all(&payload)
                    .await
                    .map_err(TransportError::Tcp)?;
                ready.flush().await.map_err(TransportError::Tcp)?;
            }
            Ok(ready)
        }));

        // A reader may have parked before the first write. Wake it so it can
        // poll the JoinHandle and register for the handshake completion.
        if let Some(waker) = self.parked_reader.take() {
            waker.wake();
        }

        accepted
    }

    fn poll_finish_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let outcome = match &mut self.state {
            DeferredState::Dialing(task) => match Pin::new(task).poll(cx) {
                Poll::Ready(outcome) => outcome,
                Poll::Pending => return Poll::Pending,
            },
            DeferredState::Ready(_) => return Poll::Ready(Ok(())),
            DeferredState::Failed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            DeferredState::Waiting(_) => return Poll::Pending,
        };

        match outcome {
            Ok(Ok(stream)) => {
                self.state = DeferredState::Ready(Box::new(stream));
                Poll::Ready(Ok(()))
            }
            Ok(Err(error)) => {
                self.state = DeferredState::Failed;
                Poll::Ready(Err(protocol_io_error(error)))
            }
            Err(error) => {
                self.state = DeferredState::Failed;
                Poll::Ready(Err(io::Error::other(format!(
                    "websocket handshake task failed: {error}"
                ))))
            }
        }
    }
}

impl Drop for DeferredWebSocketStream {
    fn drop(&mut self) {
        if let DeferredState::Dialing(task) = &self.state {
            task.abort();
        }
    }
}

impl AsyncRead for DeferredWebSocketStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.state {
            DeferredState::Ready(stream) => Pin::new(stream.as_mut()).poll_read(cx, output),
            DeferredState::Failed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            // No connection exists yet, and reading must not create one: park
            // until the first write dials.
            DeferredState::Waiting(_) => {
                this.parked_reader = Some(cx.waker().clone());
                Poll::Pending
            }
            DeferredState::Dialing(_) => match this.poll_finish_handshake(cx) {
                Poll::Ready(Ok(())) => {
                    let DeferredState::Ready(stream) = &mut this.state else {
                        unreachable!("a completed handshake must install its stream")
                    };
                    Pin::new(stream.as_mut()).poll_read(cx, output)
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

impl AsyncWrite for DeferredWebSocketStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match &mut this.state {
                DeferredState::Waiting(_) => {
                    return Poll::Ready(Ok(this.start_handshake(input)));
                }
                DeferredState::Dialing(_) => match this.poll_finish_handshake(cx) {
                    Poll::Ready(Ok(())) => continue,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                },
                DeferredState::Ready(stream) => {
                    return Pin::new(stream.as_mut()).poll_write(cx, input)
                }
                DeferredState::Failed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(this.state, DeferredState::Dialing(_)) {
            match this.poll_finish_handshake(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        match &mut this.state {
            DeferredState::Ready(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            // Nothing has been written, so there is nothing to flush.
            DeferredState::Waiting(_) => Poll::Ready(Ok(())),
            DeferredState::Failed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            DeferredState::Dialing(_) => unreachable!("the handshake was resolved above"),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(this.state, DeferredState::Dialing(_)) {
            match this.poll_finish_handshake(cx) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        match &mut this.state {
            DeferredState::Ready(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            DeferredState::Waiting(held) => Pin::new(&mut held.0).poll_shutdown(cx),
            DeferredState::Failed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            DeferredState::Dialing(_) => unreachable!("the handshake was resolved above"),
        }
    }
}

impl TransportStream for DeferredWebSocketStream {
    fn whole_write(&self, most: usize) -> usize {
        match &self.state {
            DeferredState::Waiting(held) => payload_of(held.0.whole_write(most)),
            DeferredState::Ready(stream) => stream.whole_write(most),
            DeferredState::Dialing(_) | DeferredState::Failed => payload_of(most),
        }
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

fn protocol_io_error(error: TransportError) -> io::Error {
    io::Error::other(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    use super::{WebSocketStream, READ_AHEAD};
    use crate::TransportStream;

    /// A write's frames, once its carrier has taken them, leave the stream
    /// no buffer. A data write encodes its frames into a buffer of its own,
    /// so capacity kept from the last one would only sit with the flow while
    /// it idles, beside the records a TLS session sealed from it: as much
    /// again as the write, up to the relay's 128 KiB and more.
    #[tokio::test]
    async fn a_written_frame_leaves_no_buffer_behind() {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let mut stream = WebSocketStream::new(Box::new(client), Vec::new(), 0);
        for len in [100, 32 * 1024, 128 * 1024] {
            stream.write_all(&vec![7u8; len]).await.expect("write");
            assert_eq!(
                stream.out.capacity(),
                0,
                "a {len} B write's frames were written and their buffer kept"
            );
        }
        drop(stream);
        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.expect("read");
        assert!(
            wire.len() > 100 + 32 * 1024 + 128 * 1024,
            "the frames arrived"
        );
    }

    /// A frame is sealed where it was built, a part of it after another when
    /// the connection takes no more at once.
    #[tokio::test]
    async fn a_frame_is_sealed_where_it_was_built() {
        let (mut stream, seen) = Wire::stream(&[], 1, false);
        let data: Vec<u8> = (0..250_000u32).map(|i| (i % 249) as u8).collect();
        stream.write_all(&data).await.expect("write");
        stream.flush().await.expect("flush");
        let written = std::mem::take(&mut seen.lock().unwrap().written);
        assert_eq!(written[..2], [0x82, 0xff]);
        assert_eq!(written[2..10], (data.len() as u64).to_be_bytes());
        let (key, masked) = written[10..].split_at(4);
        let came = masked.iter().zip(key.iter().cycle()).map(|(a, b)| a ^ b);
        assert!(came.eq(data));
    }

    /// What a relay is told to write at a time leaves nothing behind the last
    /// full TLS record, with a head of eight bytes and with one of fourteen,
    /// and is as much of what the relay has as that allows.
    #[tokio::test]
    async fn a_whole_write_fills_whole_tls_records() {
        const RECORD: usize = 16 * 1024;
        for records in [1, 2, 3, 4, 5, 8, 64] {
            let (mut stream, seen) = Wire::stream(&[], 1, false);
            let whole = stream.whole_write(records * RECORD);
            assert!((records * RECORD - 14..=records * RECORD - 8).contains(&whole));
            for _ in 0..2 {
                stream.write_all(&vec![7; whole]).await.expect("write");
            }
            stream.flush().await.expect("flush");
            let written = seen.lock().unwrap().written.len();
            assert_eq!(written, 2 * records * RECORD, "{records} records a write");
        }
        // Too little to fill one is taken as it is.
        let (stream, _) = Wire::stream(&[], 1, false);
        assert_eq!(stream.whole_write(8 * 1024), 8 * 1024);
    }

    /// A connection whose reads bring at most `piece` bytes each, and nothing
    /// for now once `wire` is empty, or its end if it `ends`.
    struct Wire {
        wire: VecDeque<u8>,
        piece: usize,
        ends: bool,
        seen: Arc<Mutex<Seen>>,
    }

    #[derive(Default)]
    struct Seen {
        reads: usize,
        written: Vec<u8>,
    }

    impl Wire {
        fn stream(wire: &[u8], piece: usize, ends: bool) -> (WebSocketStream, Arc<Mutex<Seen>>) {
            Self::stream_behind(Vec::new(), wire, piece, ends)
        }

        fn stream_behind(
            leftover: Vec<u8>,
            wire: &[u8],
            piece: usize,
            ends: bool,
        ) -> (WebSocketStream, Arc<Mutex<Seen>>) {
            let seen = Arc::new(Mutex::new(Seen::default()));
            let wire = Self {
                wire: wire.iter().copied().collect(),
                piece,
                ends,
                seen: seen.clone(),
            };
            (WebSocketStream::new(Box::new(wire), leftover, 0), seen)
        }
    }

    impl AsyncRead for Wire {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = &mut *self;
            if this.wire.is_empty() && !this.ends {
                return Poll::Pending;
            }
            this.seen.lock().unwrap().reads += 1;
            let length = this.wire.len().min(this.piece).min(output.remaining());
            for byte in this.wire.drain(..length) {
                output.put_slice(&[byte]);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Wire {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.seen.lock().unwrap().written.extend_from_slice(input);
            Poll::Ready(Ok(input.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl TransportStream for Wire {
        /// A few bytes at a time, which are gone from the buffer then, as
        /// TLS leaves none of what it encrypted there.
        fn poll_write_in_place(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut [u8],
            len: usize,
        ) -> Poll<io::Result<usize>> {
            assert!(buffer.len() > len, "no room behind the frame");
            let taken = len.min(100_000);
            let written = &mut self.seen.lock().unwrap().written;
            written.extend_from_slice(&buffer[..taken]);
            buffer[..taken].fill(0xee);
            Poll::Ready(Ok(taken))
        }

        fn poll_read_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll_read(cx, output)
        }

        fn poll_write_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write(cx, input)
        }
    }

    /// One read into `buffer`, or `None` when there is nothing for now.
    fn read(stream: &mut WebSocketStream, buffer: &mut [u8]) -> Option<io::Result<usize>> {
        let mut output = ReadBuf::new(buffer);
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(stream).poll_read(&mut cx, &mut output) {
            Poll::Ready(result) => Some(result.map(|()| output.filled().len())),
            Poll::Pending => None,
        }
    }

    /// A connection that takes nothing until it is told to, and wakes the
    /// last task that wanted to write, as a socket does.
    #[derive(Default)]
    struct Gate {
        open: bool,
        writer: Option<Waker>,
    }

    struct Gated {
        wire: Wire,
        gate: Arc<Mutex<Gate>>,
    }

    impl AsyncRead for Gated {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.wire).poll_read(cx, output)
        }
    }

    impl AsyncWrite for Gated {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut gate = self.gate.lock().unwrap();
            if !gate.open {
                gate.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            drop(gate);
            Pin::new(&mut self.wire).poll_write(cx, input)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut gate = self.gate.lock().unwrap();
            if !gate.open {
                gate.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl TransportStream for Gated {
        fn poll_read_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll_read(cx, output)
        }

        fn poll_write_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write(cx, input)
        }
    }

    impl Gated {
        fn stream(wire: &[u8]) -> (WebSocketStream, Arc<Mutex<Seen>>, Arc<Mutex<Gate>>) {
            let seen = Arc::new(Mutex::new(Seen::default()));
            let gate = Arc::new(Mutex::new(Gate::default()));
            let gated = Self {
                wire: Wire {
                    wire: wire.iter().copied().collect(),
                    piece: usize::MAX,
                    ends: false,
                    seen: seen.clone(),
                },
                gate: gate.clone(),
            };
            let stream = WebSocketStream::new(Box::new(gated), Vec::new(), 0);
            (stream, seen, gate)
        }
    }

    /// Counts how often a task was woken.
    #[derive(Default)]
    struct Woken(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    impl Woken {
        fn count(&self) -> usize {
            self.0.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    /// The halves of a stream may be two tasks', and the connection wakes one
    /// of them for its writes. The one whose write waits is woken, also when
    /// the other met what is queued in between.
    #[test]
    fn a_write_that_waits_is_woken_though_the_reader_came_in_between() {
        let wire = [server_frame(0x82, b"down"), server_frame(0x89, b"ping")].concat();
        for reader_goes_on in [false, true] {
            let (mut stream, _, gate) = Gated::stream(&wire);
            let (upload, download) = (Arc::new(Woken::default()), Arc::new(Woken::default()));
            let (up, down) = (Waker::from(upload.clone()), Waker::from(download));
            let (mut up, mut down) = (Context::from_waker(&up), Context::from_waker(&down));
            let mut buffer = [0; 64];

            // The first write is taken, and waits in the stream.
            assert!(Pin::new(&mut stream).poll_write(&mut up, b"one").is_ready());
            assert!(Pin::new(&mut stream)
                .poll_write(&mut up, b"two")
                .is_pending());
            let mut read = |stream: &mut WebSocketStream| {
                let mut output = ReadBuf::new(&mut buffer);
                Pin::new(stream).poll_read(&mut down, &mut output)
            };
            assert!(read(&mut stream).is_ready());
            assert!(read(&mut stream).is_pending());

            let waiting = {
                let mut gate = gate.lock().unwrap();
                gate.open = true;
                gate.writer.take()
            };
            if reader_goes_on {
                // It comes back for something else, and writes what waited.
                assert!(read(&mut stream).is_pending());
            } else {
                waiting.expect("someone waits to write").wake();
            }
            assert!(upload.count() > 0, "reader goes on: {reader_goes_on}");
            assert!(Pin::new(&mut stream).poll_write(&mut up, b"two").is_ready());
        }
    }

    /// A read that has nothing to write leaves a flush that waits alone: with
    /// both in one task, waking it would poll the two in a circle.
    #[test]
    fn a_flush_that_waits_is_not_woken_by_reads() {
        let (mut stream, _, gate) = Gated::stream(&server_frame(0x82, b"down"));
        let upload = Arc::new(Woken::default());
        let up = Waker::from(upload.clone());
        let mut up = Context::from_waker(&up);
        assert!(Pin::new(&mut stream).poll_flush(&mut up).is_pending());
        let mut buffer = [0; 64];
        assert_eq!(read(&mut stream, &mut buffer).unwrap().unwrap(), 4);
        assert!(read(&mut stream, &mut buffer).is_none());
        assert_eq!(upload.count(), 0);
        let waiting = gate.lock().unwrap().writer.take();
        waiting.expect("the flush waits").wake();
        assert_eq!(upload.count(), 1);
    }

    /// A server that sends pings and takes nothing is owed an answer to the
    /// last of them alone.
    #[test]
    fn pings_that_cannot_be_answered_do_not_pile_up() {
        const PINGS: usize = 10_000;
        let wire: Vec<u8> = (0..PINGS)
            .flat_map(|index| server_frame(0x89, &[index as u8; 125]))
            .collect();
        let (mut stream, seen, gate) = Gated::stream(&wire);
        let mut buffer = [0; 64];
        assert!(read(&mut stream, &mut buffer).is_none());
        assert!(stream.out.capacity() < 1024, "{}", stream.out.capacity());

        gate.lock().unwrap().open = true;
        assert!(read(&mut stream, &mut buffer).is_none());
        let answered = pongs(&seen.lock().unwrap().written);
        assert_eq!(answered, [vec![0; 125], vec![(PINGS - 1) as u8; 125]]);
    }

    fn server_frame(first: u8, payload: &[u8]) -> Vec<u8> {
        let length = payload.len();
        let mut frame = vec![first];
        match length {
            0..=125 => frame.push(length as u8),
            126..=0xffff => {
                frame.push(126);
                frame.extend_from_slice(&(length as u16).to_be_bytes());
            }
            _ => {
                frame.push(127);
                frame.extend_from_slice(&(length as u64).to_be_bytes());
            }
        }
        frame.extend_from_slice(payload);
        frame
    }

    /// The payloads of the pongs a client wrote, each a frame of its own.
    fn pongs(mut wire: &[u8]) -> Vec<Vec<u8>> {
        let mut pongs = Vec::new();
        while let [0x8a, length, rest @ ..] = wire {
            let (key, rest) = rest.split_at(4);
            let (payload, behind) = rest.split_at(usize::from(length & 0x7f));
            pongs.push(
                payload
                    .iter()
                    .zip(key.iter().cycle())
                    .map(|(byte, key)| byte ^ key)
                    .collect(),
            );
            wire = behind;
        }
        assert!(wire.is_empty(), "nothing but pongs was written");
        pongs
    }

    /// Frames of every form of length with control frames between them and
    /// within a message, however the connection cuts them and however much
    /// each read has room for.
    #[test]
    fn the_payload_comes_whole_whatever_the_cuts() {
        let mut wire = Vec::new();
        let mut sent = Vec::new();
        let mut asked = Vec::new();
        for (index, length) in [
            1, 0, 125, 126, 507, 508, 509, 511, 512, 513, 0, 1023, 8192, 65_535, 65_536, 7,
        ]
        .into_iter()
        .enumerate()
        {
            let payload: Vec<u8> = (0..length).map(|at| (at * 7 + index) as u8).collect();
            // A message of its own, or one that goes on in the next frame.
            wire.extend(server_frame([0x82, 0x02, 0x80, 0x81][index % 4], &payload));
            sent.extend_from_slice(&payload);
            let ping = vec![index as u8; index * 125 / 15];
            wire.extend(server_frame(0x89, &ping));
            asked.push(ping);
            wire.extend(server_frame(0x8a, b"nobody asked"));
        }
        wire.extend(server_frame(0x88, &1000u16.to_be_bytes()));
        wire.extend(server_frame(0x82, b"late"));

        for with_the_handshake in [0, 1, 3, 700, 20_000, wire.len()] {
            for piece in [1, 2, 5, 126, 511, 512, 513, 8196, usize::MAX] {
                for room in [1, 3, 512, 8192, 128 * 1024] {
                    let (leftover, rest) = wire.split_at(with_the_handshake);
                    let (mut stream, seen) =
                        Wire::stream_behind(leftover.to_vec(), rest, piece, true);
                    let mut buffer = vec![0; room];
                    let mut received = Vec::new();
                    loop {
                        match read(&mut stream, &mut buffer).expect("all of it is there") {
                            Ok(0) => break,
                            Ok(length) => received.extend_from_slice(&buffer[..length]),
                            Err(error) => panic!("{error}"),
                        }
                    }
                    let case = (with_the_handshake, piece, room);
                    assert!(received == sent, "{case:?}: another payload");
                    assert_eq!(pongs(&seen.lock().unwrap().written), asked, "{case:?}");
                    assert_eq!(read(&mut stream, &mut buffer).unwrap().unwrap(), 0);
                }
            }
        }
    }

    /// A long message is not waited for: a frame is as long as the server's
    /// write, and what it is part of may be waiting for these very bytes.
    #[test]
    fn a_payload_goes_on_as_it_arrives() {
        let frame = server_frame(0x82, &[7; 100_000]);
        let (mut stream, _) = Wire::stream(&frame[..10 + 1000], usize::MAX, false);
        let mut buffer = vec![0; 128 * 1024];
        let mut received = 0;
        while let Some(length) = read(&mut stream, &mut buffer) {
            received += length.unwrap();
        }
        assert_eq!(received, 1000);
    }

    /// A read goes on over the end of a payload, where the next frame's head
    /// is, so a download takes one read of the connection for a frame.
    #[test]
    fn a_frame_takes_one_read_of_the_connection() {
        const FRAMES: usize = 100;
        let wire = server_frame(0x82, &[7; 8192]).repeat(FRAMES);
        let (mut stream, seen) = Wire::stream(&wire, usize::MAX, false);
        let mut buffer = vec![0; 128 * 1024];
        let mut received = 0;
        while let Some(length) = read(&mut stream, &mut buffer) {
            received += length.unwrap();
        }
        assert_eq!(received, FRAMES * 8192);
        let reads = seen.lock().unwrap().reads;
        assert!(reads <= FRAMES + 1, "{reads} reads for {FRAMES} frames");
    }

    /// What was good before it goes out first, and the error stays for every
    /// read after it.
    #[test]
    fn a_broken_frame_or_an_early_end_stays_an_error() {
        let good = server_frame(0x82, b"good");
        for (ending, ends, expected) in [
            (vec![0xc2, 1, 1], false, "reserved bit"),
            (vec![0x82, 0x81], false, "must not be masked"),
            (vec![0x85, 1, 1], false, "unknown opcode 0x5"),
            (server_frame(0x88, &[3, 234]), false, "close status 1002"),
            (Vec::new(), true, "without a close frame"),
            (vec![0x82], true, "without a close frame"),
            (vec![0x82, 126, 1], true, "without a close frame"),
            (vec![0x89, 5, 1], true, "without a close frame"),
            (vec![0x82, 126, 1, 1], true, "without a close frame"),
        ] {
            let wire = [&good[..], &ending].concat();
            for piece in [1, usize::MAX] {
                let (mut stream, _) = Wire::stream(&wire, piece, ends);
                let mut buffer = [0; 64];
                let mut received = Vec::new();
                let error = loop {
                    match read(&mut stream, &mut buffer).expect("an answer") {
                        Ok(length) => {
                            assert!(length > 0, "{ending:?}: a clean end");
                            received.extend_from_slice(&buffer[..length]);
                        }
                        Err(error) => break error,
                    }
                };
                assert_eq!(received, b"good");
                assert!(error.to_string().contains(expected), "{ending:?}: {error}");
                for _ in 0..2 {
                    let again = read(&mut stream, &mut buffer).unwrap().unwrap_err();
                    assert_eq!(again.to_string(), error.to_string());
                }
            }
        }
    }

    /// A connection keeps room for a head and for no more, also when a server
    /// that spoke first had sent much along with its answer to the handshake.
    #[test]
    fn a_quiet_connection_holds_no_payload() {
        let frame = server_frame(0x82, &[7; 60_000]);
        let (mut stream, _) = Wire::stream_behind(frame.clone(), &frame, usize::MAX, false);
        let mut buffer = vec![0; 16 * 1024];
        let mut received = 0;
        while let Some(length) = read(&mut stream, &mut buffer) {
            received += length.unwrap();
        }
        assert_eq!(received, 2 * 60_000);
        assert!(stream.ahead.is_empty());
        assert!(stream.ahead.capacity() <= READ_AHEAD);
    }
}
