//! Xray's HTTPUpgrade transport: an upgrade handshake with no RFC 6455
//! machinery behind it. After the 101 the connection is raw bytes in both
//! directions — no framing, no keepalive, no close handshake.
//!
//! Three details diverge from what a careful implementer would guess, and all
//! three are load-bearing against a real Xray server:
//!
//! 1. Response validation is **stricter** than WebSocket's. The status line is
//!    compared as the exact string `101 Switching Protocols`, and `Connection`
//!    must equal `upgrade` exactly after lowercasing — no token-list parsing.
//! 2. The configured path is assigned to Go's `URL.Path`, which escapes `?`, so
//!    `/ws?foo=bar` goes out as `/ws%3Ffoo=bar` where WebSocket would send a
//!    real query string.
//! 3. `ed` carries no payload here. Xray's client uses it to send application
//!    bytes before reading the 101, but Xray's inbound upgrade handler can
//!    strand those coalesced bytes in its `bufio.Reader`. Waiting for the 101
//!    is therefore required for lossless Xray-to-Xray interoperability.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::http_headers::{escape_decoded_path, write_upgrade_request};
use super::{apply_masquerade, serialize_request, HeaderMap};
use crate::httpupgrade_key_fallback::Refusal;
use crate::{BoxedTransportStream, TransportError, TransportStream};

/// Everything the dial needs, already resolved from config plus the security
/// layer's server name.
#[derive(Debug, Clone)]
pub struct HttpUpgradeConfig {
    /// Normalized path. May contain a `?`, which is percent-escaped on the wire
    /// because Go assigns it to `URL.Path`.
    pub path: String,
    /// `Host` header value: config `host`, else the TLS server name, else the
    /// destination address. Never carries a port.
    pub host: String,
    pub headers: Vec<(String, String)>,
}

const EXPECTED_STATUS: &str = "HTTP/1.1 101 Switching Protocols";
const MAX_RESPONSE_HEAD: usize = 64 * 1024;

/// The upgrade as Xray-core's current client sends it: with a fresh
/// `Sec-Websocket-Key` and `Sec-Websocket-Version: 13` unless the config set
/// them. The dialer's keyless retry (`crate::httpupgrade_key_fallback`) goes
/// through `upgrade_attempt` instead.
pub async fn connect_httpupgrade(
    stream: BoxedTransportStream,
    config: &HttpUpgradeConfig,
) -> Result<BoxedTransportStream, TransportError> {
    upgrade_attempt(stream, config, true)
        .await
        .map_err(|failure| failure.error)
}

/// How an upgrade attempt failed, and whether the server refused the upgrade
/// itself.
pub(crate) struct UpgradeFailure {
    pub(crate) error: TransportError,
    /// Set when the server answered with a 4xx other than 429 or closed
    /// the connection before a response head was complete; `None` for every
    /// other failure: a write or read error, a head that is too long, a 101
    /// with the wrong headers.
    pub(crate) refusal: Option<Refusal>,
}

impl From<TransportError> for UpgradeFailure {
    fn from(error: TransportError) -> Self {
        Self {
            error,
            refusal: None,
        }
    }
}

/// One upgrade on an established stream. `with_key` says whether the
/// `Sec-Websocket-Key` and `Sec-Websocket-Version` headers the config did not
/// set are added: Xray-core's current client does, and up to v26.4.25 it did
/// not. Everything else of the request is the same either way, and the config's
/// own headers are sent as written.
///
/// `ed` has no payload in this transport (see the module's third point), so
/// there is no early data to differ between the two forms.
pub(crate) async fn upgrade_attempt(
    mut stream: BoxedTransportStream,
    config: &HttpUpgradeConfig,
    with_key: bool,
) -> Result<BoxedTransportStream, UpgradeFailure> {
    let mut headers = HeaderMap::new();
    for (key, value) in &config.headers {
        headers.set(key, value);
    }
    apply_masquerade(&mut headers, "ws");
    headers.set("Connection", "Upgrade");
    headers.set("Upgrade", "websocket");

    // Go Header.Values/Set canonicalize WebSocket to Websocket. Config keys
    // retain their literal spelling, matching upstream AddHeader semantics.
    if with_key {
        if headers.get("Sec-Websocket-Key").is_none() {
            headers.set("Sec-Websocket-Key", &super::websocket::client_key());
        }
        if headers.get("Sec-Websocket-Version").is_none() {
            headers.set("Sec-Websocket-Version", "13");
        }
    }

    let request = serialize_request(
        "GET",
        &escape_decoded_path(&config.path),
        &config.host,
        &headers,
    );
    write_upgrade_request(&mut stream, &request)
        .await
        .map_err(TransportError::Tcp)?;

    let leftover = read_and_validate_response(&mut stream).await?;
    Ok(Box::new(PrefixedStream::new(stream, leftover)))
}

/// Reads the response headers and returns any payload bytes that arrived in the
/// same read.
///
/// Xray drops those bytes; we keep them, because losing them is a silent
/// data-corruption bug waiting for a server that speaks first.
async fn read_and_validate_response(
    stream: &mut BoxedTransportStream,
) -> Result<Vec<u8>, UpgradeFailure> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let header_end = loop {
        let read = stream.read(&mut chunk).await.map_err(TransportError::Tcp)?;
        if read == 0 {
            return Err(UpgradeFailure {
                error: TransportError::HttpUpgradeRejected(
                    "connection closed before the response headers".to_owned(),
                ),
                refusal: Some(Refusal::ClosedBeforeResponse),
            });
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() > MAX_RESPONSE_HEAD {
            return Err(TransportError::HttpUpgradeRejected(
                "response headers exceeded 64 KiB".to_owned(),
            )
            .into());
        }
    };

    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    validate_response_head(&head).map_err(|error| UpgradeFailure {
        refusal: status_refusal(&head),
        error,
    })?;

    Ok(buffer[header_end + 4..].to_vec())
}

/// The refusal a response head's status line is: the server's own "no" to the
/// request, a 4xx other than 429. sing-box answers a keyed upgrade with 404.
///
/// Not a refusal, so never retried: a 5xx (a gateway that cannot reach its
/// origin says nothing about the key, and a second connection would double the
/// load on a line that is failing), a 429 (the server asked for fewer
/// requests), any 1xx, 2xx or 3xx, a 101 that fails the stricter checks (its
/// reason phrase, its `Connection` and `Upgrade` headers), and a line that is
/// no status line.
fn status_refusal(head: &str) -> Option<Refusal> {
    let status = head.split("\r\n").next()?;
    let mut parts = status.split(' ');
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    let code: u16 = parts.next()?.parse().ok()?;
    ((400..500).contains(&code) && code != 429).then_some(Refusal::Status(code))
}

/// Checks the status line and the two upgrade headers.
///
/// Shared by both dial modes: whether the response is read during the dial or
/// on the first read afterwards, it is held to the same rules.
fn validate_response_head(head: &str) -> Result<(), TransportError> {
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    if status != EXPECTED_STATUS {
        return Err(TransportError::HttpUpgradeRejected(format!(
            "unexpected status line `{status}`"
        )));
    }

    let mut connection = None;
    let mut upgrade = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim().to_ascii_lowercase();
        if name.eq_ignore_ascii_case("connection") && connection.is_none() {
            connection = Some(value);
        } else if name.eq_ignore_ascii_case("upgrade") && upgrade.is_none() {
            upgrade = Some(value);
        }
    }

    // Exact equality, not token-list membership: Xray compares these with `==`
    // after lowercasing, so `Connection: Upgrade, keep-alive` is a failure.
    if connection.as_deref() != Some("upgrade") {
        return Err(TransportError::HttpUpgradeRejected(
            "Connection header must be exactly `upgrade`".to_owned(),
        ));
    }
    if upgrade.as_deref() != Some("websocket") {
        return Err(TransportError::HttpUpgradeRejected(
            "Upgrade header must be exactly `websocket`".to_owned(),
        ));
    }

    Ok(())
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

/// A stream that drains a leading buffer before delegating to the socket.
///
/// The buffer holds whatever arrived in the same read as the response headers;
/// the HTTP CONNECT outbound uses it for the same reason.
pub struct PrefixedStream {
    inner: BoxedTransportStream,
    prefix: Vec<u8>,
    consumed: usize,
}

impl PrefixedStream {
    pub fn new(inner: BoxedTransportStream, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            consumed: 0,
        }
    }

    /// Serves the next read from the prefix, if any is left.
    fn drain_prefix(&mut self, output: &mut ReadBuf<'_>) -> bool {
        let remaining = &self.prefix[self.consumed..];
        if remaining.is_empty() {
            return false;
        }

        let take = remaining.len().min(output.remaining());
        output.put_slice(&remaining[..take]);
        self.consumed += take;
        if self.consumed == self.prefix.len() {
            // The buffer is spent; give the memory back rather than carry it
            // for the life of the connection.
            self.prefix = Vec::new();
            self.consumed = 0;
        }
        true
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.drain_prefix(output) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, output)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The direct-mode methods forward to the plain ones. Record alignment exists
/// only for Vision, which the compatibility matrix keeps off this transport.
impl TransportStream for PrefixedStream {
    fn whole_write(&self, most: usize) -> usize {
        self.inner.whole_write(most)
    }

    fn has_own_socket(&self) -> bool {
        self.inner.has_own_socket()
    }

    fn poll_write_in_place(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
        len: usize,
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner).poll_write_in_place(cx, buffer, len)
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
