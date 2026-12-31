//! The gRPC message framing Xray's `Hunk` rides in.
//!
//! `message Hunk { bytes data = 1; }` (`Xray-core/transport/internet/grpc/
//! encoding/stream.proto:6-8`) behind gRPC's own five-byte prefix, so one
//! write of N bytes is: a compression flag, a big-endian u32 length, the
//! protobuf tag `0x0a`, a varint length, and the payload. Overhead is seven
//! bytes below 128 and eight below 16384.
//!
//! Xray's write side (`encoding/hunkconn.go:131-140`, `Write`) hands the
//! whole buffer straight to `hc.Send(&Hunk{Data: buf[:]})` for every write,
//! including a zero-length one — nothing on that path special-cases an empty
//! slice. But proto3 `bytes` fields have *implicit* presence: a value of
//! length zero is the field's default and generated marshalling code skips
//! it rather than emitting an empty entry. The generated `Hunk` field has no
//! `optional` keyword (`stream.pb.go:26`, tag `protobuf:"bytes,1,opt,name=
//! data,proto3"` — proto3's plain `opt`, not `oneof`-backed presence), so
//! protobuf-go's field-coder table selects the "NoZero" coder for it:
//! `!fd.HasPresence()` routes `BytesKind` to `coderBytesNoZero`
//! (`google.golang.org/protobuf@v1.36.11/internal/impl/codec_tables.go:
//! 200,273-278`), whose `appendBytesNoZero` returns the buffer untouched
//! when `len(v) == 0` (`codec_gen.go:5477-5485`), never writing the tag byte.
//! So an empty write serializes to a *zero-length* Hunk message: still a real
//! gRPC frame (length 0 in the five-byte prefix), just with no protobuf body
//! after it — not `0a 00`, which would claim a present-but-empty field.
//!
//! Everything above is the `Tun` RPC. `TunMulti` carries `MultiHunk`, a
//! different message, and the difference reaches only the read side: see
//! [`HunkMode`] for what it is, and [`encode_hunk`] for why one encoder still
//! serves both.

use std::ops::Range;

use bytes::{Buf, Bytes};

/// Which of Xray's two tunnel messages a call carries.
///
/// `multiMode` is not a different `:path` with the same payload behind it: the
/// two RPCs carry different messages. `rpc Tun` streams `Hunk`, whose `data` is
/// a singular `bytes`; `rpc TunMulti` streams `MultiHunk`, whose `data` is
/// `repeated bytes` (`Xray-core/transport/internet/grpc/encoding/
/// stream.proto:6-17`). On the read side that is the whole difference:
/// `MultiHunkReaderWriter.forceFetch` takes `hunk.Data` as a `[][]byte` and
/// `ReadMultiBuffer` walks every element of it (`encoding/multiconn.go:
/// 71-113`), so in multi mode each occurrence of field 1 is payload, where in
/// single mode only the last one is.
///
/// It is a constructor argument of [`HunkDecoder`] rather than a setter, and
/// the same value picks the `:path` in [`grpc_request_path`],
/// because the two must agree: a decoder in single mode on a `TunMulti` call
/// drops every chunk of a message bar its last, with no error and nothing
/// logged. `h2client::GrpcCall` is where the one value is derived and the pair
/// travels together.
///
/// [`grpc_request_path`]: super::test_only::grpc_request_path
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HunkMode {
    /// `rpc Tun (stream Hunk)`.
    Single,
    /// `rpc TunMulti (stream MultiHunk)`.
    Multi,
}

/// `payloadLen + sizeLen` (`grpc@v1.81.0/rpc_util.go:858-860`).
const GRPC_HEADER_LEN: usize = 5;

/// No varint of a `usize` is longer, so one fixed-size scratch array holds any
/// of them.
const MAX_VARINT_LEN: usize = 10;

/// grpc-go's `defaultClientMaxReceiveMessageSize`
/// (`grpc@v1.81.0/clientconn.go:141`). Xray installs no `MaxCallRecvMsgSize`
/// call option anywhere under `transport/internet/grpc/`, so the stock client
/// default is what a real Xray peer holds itself to and what we hold it to.
const MAX_RECEIVE_MESSAGE_SIZE: usize = 1024 * 1024 * 4;

/// The largest message whose place is made before its bytes have arrived. A
/// longer one grows with what arrives: its length is only the peer's word.
const MAX_MESSAGE_ALLOCATED_AHEAD: usize = 64 * 1024;

/// The largest payload one `Hunk` may carry.
/// [`GrpcStream::poll_write`](super::test_only::GrpcStream) puts far less in
/// one.
///
/// The bound is the peer's receive cap rather than gRPC's own `u32` length
/// prefix, because that is the one a real call reaches: an Xray gRPC inbound is
/// a stock grpc-go server — nothing under `Xray-core/transport/internet/grpc/`
/// installs a `MaxRecvMsgSize` — so it holds a message to
/// `defaultServerMaxReceiveMessageSize` (`grpc@v1.81.0/server.go:60,191`) and
/// answers a longer one with `ResourceExhausted`, ending the RPC. Our own
/// decoder refuses one on the same grounds, so an unclamped write could frame a
/// message neither end would read.
///
/// Five bytes below the cap: the protobuf tag, plus the four-byte varint a
/// length this size takes. [`encode_hunk`] of exactly this many bytes therefore
/// produces a body of exactly the cap.
pub const MAX_HUNK_PAYLOAD_LEN: usize = MAX_RECEIVE_MESSAGE_SIZE - 5;

/// Writes `value` into `out` and reports how many bytes it took.
///
/// The width is wanted before the message is assembled, because it is what
/// makes the buffer exactly the right size — see [`encode_hunk`]. Encoding
/// into scratch and measuring is the only derivation of it there is: computing
/// the width a second way, to size the buffer, would be a second opinion that
/// need only disagree once, after an edit to either, to leave the length
/// prefix describing a body that is not there.
fn put_varint(out: &mut [u8; MAX_VARINT_LEN], mut value: usize) -> usize {
    let mut width = 0;
    while value >= 0x80 {
        out[width] = (value as u8) | 0x80;
        width += 1;
        value >>= 7;
    }
    out[width] = value as u8;
    width + 1
}

/// Encodes one write as a single uncompressed `Hunk` message.
///
/// **The same bytes serve [`HunkMode::Multi`], which is why there is no
/// multi-mode encoder.** A `MultiHunk` carrying one element marshals to the
/// identical body: `appendBytesSlice` writes `0a <varint> <payload>` per
/// element (`protobuf@v1.36.11/internal/impl/codec_gen.go:5558-5565`), which
/// for one element is what the singular coder writes. An empty write matches
/// too, by a different route — that loop does *not* skip a zero-length element,
/// but `WriteMultiBuffer` never hands it one: it drops every zero-length buffer
/// before building the slice (`Xray-core/transport/internet/grpc/encoding/
/// multiconn.go:121-129`), so an empty `MultiBuffer` becomes `MultiHunk{Data:
/// [][]byte{}}`, over which the loop writes nothing at all, exactly as
/// `Hunk{Data: nil}` does. Checked by marshalling both with Xray's own
/// generated types.
///
/// **What is forgone is the batching**, and deliberately. Xray writes several
/// elements per message because the layer above hands it a `buf.MultiBuffer`
/// with several buffers already in it; `AsyncWrite::poll_write` is handed one
/// contiguous slice per call, so there is no batch here to pack. Making one
/// would mean holding a write back for a sibling that may never come, which
/// buys a few bytes of protobuf overhead at the cost of latency on a tunnel.
///
/// The buffer is allocated to the encoded size *exactly*, which is the whole
/// cost of the write path rather than tidiness: `Bytes::from(Vec<u8>)` adopts
/// the allocation as it stands when `len == cap` and otherwise boxes a
/// `Shared` header alongside it (`bytes-1.11.1/src/bytes.rs:960-979`), so a
/// buffer sized by a safe upper bound costs a second allocation on every
/// write. Measured with a counting global allocator over 10000 writes at 4,
/// 16 and 128 KiB: 1.00 allocations per write here against 2.00 for an
/// over-reserved `BytesMut`, at every size.
///
/// A `BytesMut` carried on the stream and split per write is the tempting way
/// to reach 0.00, and it is a trap: `BytesMut::split` is `split_to(len)`, which
/// `shallow_clone`s both halves onto one `Shared`
/// (`bytes-1.11.1/src/bytes_mut.rs:394-411,1061-1069`), so the stream keeps the
/// largest frame it ever encoded alive for as long as it lives while reporting
/// a `capacity()` of single digits.
///
/// The length prefix is written last, patched back over the placeholder from
/// what actually landed in the buffer rather than from the count that sized
/// it. The two agreeing is then the one thing worth asserting, and the
/// `len == cap` check below is exactly that assertion: a prefix that lied
/// about its body would corrupt the wire silently, since the decoder trusts it
/// to know where the message ends.
///
/// The one input this cannot frame is a payload past gRPC's `u32` length
/// prefix, and the guard for it lives in the caller rather than here:
/// [`GrpcStream::poll_write`](super::test_only::GrpcStream) takes 16 KiB of a
/// write at most and returns the shorter count, which `AsyncWrite` permits and
/// `write_all` loops on. A transport crate in a proxy should not crash on how
/// large a caller's buffer is, so the assertion below is a statement of that
/// contract rather than a check anything is expected to reach.
pub fn encode_hunk(payload: &[u8]) -> Vec<u8> {
    let mut varint = [0u8; MAX_VARINT_LEN];
    let varint_len = put_varint(&mut varint, payload.len());

    // No tag, no varint for an empty payload: proto3 drops a zero-length
    // `bytes` field entirely (see the module doc), so the message body is
    // empty and only the five-byte gRPC prefix, with length 0, goes out.
    let sized_body = if payload.is_empty() {
        0
    } else {
        1 + varint_len + payload.len()
    };

    let mut out = Vec::with_capacity(GRPC_HEADER_LEN + sized_body);
    out.push(0x00); // uncompressed
    out.extend_from_slice(&[0x00; GRPC_HEADER_LEN - 1]); // length placeholder
    if !payload.is_empty() {
        out.push(0x0a); // field 1, wire type 2
        out.extend_from_slice(&varint[..varint_len]);
        out.extend_from_slice(payload);
    }

    let written_body = out.len() - GRPC_HEADER_LEN;
    debug_assert!(
        u32::try_from(written_body).is_ok(),
        "a Hunk body of {written_body} bytes cannot state its own length in gRPC's u32 prefix"
    );
    out[1..GRPC_HEADER_LEN].copy_from_slice(&(written_body as u32).to_be_bytes());
    debug_assert_eq!(
        out.len(),
        out.capacity(),
        "the sized body and the written body disagree, which both costs \
         `Bytes::from` an allocation and means the length prefix is wrong"
    );

    out
}

/// Reassembles `Hunk` messages from however the HTTP/2 layer chops the stream.
///
/// **An empty payload is not end of stream.** `encode_hunk(&[])` puts a real
/// five-byte, zero-body message on the wire (see the module doc), and Xray's
/// own reader treats it as a legal zero-byte read: `HunkReaderWriter.Read`
/// fetches the hunk, `copy(buf, h.buf[0:])` copies nothing and it returns
/// `(0, nil)` (`Xray-core/transport/internet/grpc/encoding/hunkconn.go:
/// 91-105`). In Rust `Ok(0)` out of an `AsyncRead` means EOF instead, so
/// whatever wrapper sits above this decoder must *not* forward an empty
/// payload to its caller as a completed read — it has to loop and ask for the
/// next message. Translating one into EOF would tear down a live tunnel the
/// moment a peer flushed an empty write.
///
/// **The mode is not defaulted.** There is no `Default` impl and no setter, so
/// a decoder cannot exist without being told which message it is reading; see
/// [`HunkMode`] for what the wrong answer costs.
///
/// **A message that lies whole in what one DATA frame brought is not copied**:
/// its payload is a part of the frame. grpc-go starts every message in a frame
/// of its own, and Xray's server writes 8 KiB in one, so that is each of them.
/// Only a message cut by the end of a frame is put together, by itself.
#[derive(Debug)]
pub struct HunkDecoder {
    mode: HunkMode,
    /// The start of a message whose rest has not arrived.
    started: Vec<u8>,
    /// What has arrived behind it and was not looked at yet.
    arrived: Bytes,
}

impl HunkDecoder {
    pub fn new(mode: HunkMode) -> Self {
        Self {
            mode,
            started: Vec::new(),
            arrived: Bytes::new(),
        }
    }

    /// Takes a copy of `bytes`, for a caller that has no `Bytes`.
    pub fn push(&mut self, bytes: &[u8]) {
        self.push_chunk(Bytes::copy_from_slice(bytes));
    }

    /// Takes what a DATA frame brought.
    pub fn push_chunk(&mut self, chunk: Bytes) {
        self.arrived = if self.arrived.is_empty() {
            chunk
        } else {
            [&self.arrived[..], &chunk[..]].concat().into()
        };
    }

    /// The next complete message's payload, or `None` when more bytes are
    /// needed. `Err` means the stream is unusable, not that it stalled.
    ///
    /// The error stays a `String` rather than becoming
    /// `TransportError::Grpc`, which now exists: this decoder is pure framing
    /// with nothing transport-shaped to say, and `GrpcStream` is where the
    /// message picks up its `io::Error` wrapper anyway. The sibling decoder
    /// returns `TransportError::WebSocketProtocol`
    /// (`websocket_frame.rs:next_event`) only because it was written before
    /// there was a caller to hold that concern.
    pub fn next_payload(&mut self) -> Result<Option<Bytes>, String> {
        while !self.started.is_empty() {
            let total = message_len(&self.started)?;
            let missing = total.unwrap_or(GRPC_HEADER_LEN) - self.started.len();
            if missing == 0 {
                let payload = parse_hunk(&self.started[GRPC_HEADER_LEN..], self.mode)?;
                let message = std::mem::take(&mut self.started).into();
                return Ok(Some(payload.cut_from(message)));
            }
            if self.arrived.is_empty() {
                return Ok(None);
            }
            if total.is_some_and(|total| total <= MAX_MESSAGE_ALLOCATED_AHEAD) {
                self.started.reserve_exact(missing);
            }
            let more = self.arrived.split_to(missing.min(self.arrived.len()));
            self.started.extend_from_slice(&more);
        }

        match message_len(&self.arrived)? {
            Some(total) if total <= self.arrived.len() => {
                let payload = parse_hunk(&self.arrived[GRPC_HEADER_LEN..total], self.mode)?;
                let message = self.arrived.split_to(total);
                Ok(Some(payload.cut_from(message)))
            }
            total => {
                let arrived = std::mem::take(&mut self.arrived);
                if let Some(total) = total.filter(|total| *total <= MAX_MESSAGE_ALLOCATED_AHEAD) {
                    self.started.reserve_exact(total);
                }
                self.started.extend_from_slice(&arrived);
                Ok(None)
            }
        }
    }

    /// How many bytes of a message that has not finished arriving the decoder
    /// is holding.
    ///
    /// `Ok(None)` alone cannot tell "the peer has sent whole messages and
    /// stopped" from "a Hunk arrived cut in half": both stall identically, so
    /// an `AsyncRead` wrapper that only watched `next_payload` would report a
    /// clean EOF over a truncated message and silently drop it. grpc-go draws
    /// the line — an `io.EOF` landing part-way through the five-byte header
    /// becomes `io.ErrUnexpectedEOF`
    /// (`grpc@v1.81.0/internal/transport/transport.go:360-380`), and so does
    /// one landing inside a body the header already promised
    /// (`rpc_util.go:787-792`). `GrpcStream` draws it the same way: a non-zero
    /// count when the h2 stream ends is truncation, not EOF.
    pub fn buffered_len(&self) -> usize {
        self.started.len() + self.arrived.len()
    }
}

/// The length of the message `bytes` starts with, its prefix included, or
/// `None` while the prefix is not whole.
///
/// Both checks below run off the header alone, before the body is waited for,
/// mirroring `recvMsg`: it reads the five bytes, rejects an over-long length,
/// and only then calls `p.r.Read(int(length))`
/// (`grpc@v1.81.0/rpc_util.go:771-794`). Deferring either to "once the body
/// arrives" would let a peer make us hold an arbitrary buffer by declaring a
/// length it never sends.
fn message_len(bytes: &[u8]) -> Result<Option<usize>, String> {
    let Some(header) = bytes.first_chunk::<GRPC_HEADER_LEN>() else {
        return Ok(None);
    };
    match header[0] {
        0 => {}
        // `checkRecvPayload` refuses `compressionMade` outright when the
        // response carried no `grpc-encoding`, which ours never does:
        // "compressed flag set with identity or empty encoding"
        // (`grpc@v1.81.0/rpc_util.go:894-906`).
        1 => {
            return Err(
                "gRPC message has the compressed flag set but no grpc-encoding was negotiated"
                    .to_owned(),
            )
        }
        format => return Err(format!("unexpected gRPC payload format {format}")),
    }

    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if length > MAX_RECEIVE_MESSAGE_SIZE {
        return Err(format!(
            "gRPC message of {length} bytes exceeds the {MAX_RECEIVE_MESSAGE_SIZE} byte \
             receive limit"
        ));
    }
    Ok(Some(GRPC_HEADER_LEN + length))
}

/// A message's payload.
enum Payload {
    /// A part of the message's body.
    Within(Range<usize>),
    /// Several elements of a `MultiHunk`, put together.
    Joined(Vec<u8>),
}

impl Payload {
    fn cut_from(self, mut message: Bytes) -> Bytes {
        match self {
            Payload::Within(range) => {
                message.truncate(GRPC_HEADER_LEN + range.end);
                message.advance(GRPC_HEADER_LEN + range.start);
                message
            }
            Payload::Joined(joined) => joined.into(),
        }
    }
}

/// The body of a `Hunk` or a `MultiHunk`: field 1 is the payload, everything
/// else is skipped.
///
/// **What `mode` decides is what a *repeated* field 1 means**, and the two
/// answers are opposites because the two messages are:
///
/// * `Hunk.data` is a singular `bytes`, so protobuf-go assigns it —
///   `consumeBytesNoZero` does `*p.Bytes() = append(([]byte)(nil), v...)`
///   (`protobuf@v1.36.11/internal/impl/codec_gen.go:5489-5500`) — and the
///   earlier entry is overwritten: `0a 02 "hi" 0a 03 "yo!"` decodes to `"yo!"`.
///   Concatenating would put bytes into the tunnel that the Go peer never put
///   there, which for a byte stream is worse than matching a quirk: Xray
///   marshals one `Data` per `Hunk`, so a second entry already means we and the
///   peer disagree about the message.
/// * `MultiHunk.data` is `repeated bytes` (`Xray-core/transport/internet/grpc/
///   encoding/stream.proto:10-12`), so `consumeBytesSlice` *appends* —
///   `*sp = append(*sp, append(emptyBuf[:], v...))` (`codec_gen.go:5568-5580`)
///   — and the same body decodes to two elements. Every one of them is payload:
///   `forceFetch` keeps the whole `[][]byte` and `ReadMultiBuffer` walks it
///   into the `MultiBuffer` it returns (`encoding/multiconn.go:71-113`).
///   Dropping all but the last is the entire point of the mode, silently
///   discarded.
///
/// Both verified by unmarshalling the same bytes into Xray's own generated
/// types: `Hunk.Data` comes back `"yo!"`, `MultiHunk.Data` comes back
/// `["hi" "yo!"]`.
///
/// The elements are concatenated rather than handed over separately because
/// the layer above is a byte stream: `ReadMultiBuffer` feeds its elements to a
/// `cnc.Connection` that copies them out in order, and it skips the zero-length
/// ones (`multiconn.go:96-99`) — which concatenation does by construction.
///
/// One behaviour common to both messages: **a wire-type mismatch on field 1 is
/// not a parse error.** Both field coders return `errUnknown` for `wtyp !=
/// BytesType` (`codec_gen.go:5490-5492` and `:5570-5572`), and
/// `unmarshalPointerEager` then skips the value as an unknown field instead of
/// failing (`internal/impl/decode.go:218-231`). So it is handled here by the
/// same skip path as an unrecognised field number.
///
/// One deliberate divergence: wire type 3 (start group). protobuf-go walks the
/// group to its `EndGroupType` and skips it (`protowire/wire.go:130-153`),
/// which needs a recursive skipper and its own depth limit. Neither message has
/// a group in it, so a group here means the peer is not sending one of them,
/// and refusing is safer than recursing on its say-so.
fn parse_hunk(body: &[u8], mode: HunkMode) -> Result<Payload, String> {
    // `MaxValidNumber` (`protobuf@v1.36.11/encoding/protowire/wire.go:24-27`),
    // enforced here because the decoder that unmarshals a `Hunk` enforces it:
    // `unmarshalPointerEager` parses every tag inline and refuses a field
    // number outside `MinValidNumber..=MaxValidNumber` with `errDecode`
    // (`internal/impl/decode.go:153-158`).
    //
    // **`protowire.ConsumeTag` is the more permissive reading and the wrong
    // one to match.** It checks only `num < MinValidNumber`, and `DecodeTag`
    // cuts at `MaxInt32` rather than at `MaxValidNumber`
    // (`wire.go:168-178,525-531`), so on its own it passes every number below
    // 2^31. Nothing on `proto.Unmarshal`'s path calls it. Checked rather than
    // reasoned: a body whose unknown field is numbered 2^29 comes back from
    // both `encoding.Hunk` and `encoding.MultiHunk` as "cannot parse invalid
    // wire-format data", and one numbered 2^29 - 1 unmarshals clean.
    const MAX_FIELD_NUMBER: u64 = (1 << 29) - 1;

    let mut data = 0..0;
    let mut joined = Vec::new();
    let mut cursor = 0;

    while cursor < body.len() {
        let (tag, width) = read_varint(&body[cursor..])?;
        cursor += width;

        let field = tag >> 3;
        if field == 0 || field > MAX_FIELD_NUMBER {
            return Err(format!("protobuf field number {field} is out of range"));
        }

        let wire_type = tag & 7;
        if wire_type == 2 {
            let (length, width) = read_varint(&body[cursor..])?;
            let start = cursor + width; // `read_varint` already proved it fits
            let end = usize::try_from(length)
                .ok()
                .and_then(|length| start.checked_add(length))
                .filter(|end| *end <= body.len())
                .ok_or_else(|| {
                    format!("protobuf field {field} declares {length} bytes, past the end of the gRPC message")
                })?;

            if field == 1 {
                // All that the mode changes: `Hunk` assigns, `MultiHunk`
                // appends. See this function's doc for the two coders.
                if mode == HunkMode::Single || data.is_empty() {
                    data = start..end;
                } else {
                    if joined.is_empty() {
                        joined.reserve_exact(body.len());
                        joined.extend_from_slice(&body[data.clone()]);
                    }
                    joined.extend_from_slice(&body[start..end]);
                }
            }
            cursor = end;
            continue;
        }

        let value_width = match wire_type {
            // The varint's own bounds check is `read_varint`'s.
            0 => read_varint(&body[cursor..])?.1,
            1 => 8,
            5 => 4,
            other => return Err(format!("unsupported protobuf wire type {other}")),
        };
        cursor = cursor
            .checked_add(value_width)
            .filter(|end| *end <= body.len())
            .ok_or_else(|| {
                format!("protobuf field {field} runs past the end of the gRPC message")
            })?;
    }

    Ok(if joined.is_empty() {
        Payload::Within(data)
    } else {
        Payload::Joined(joined)
    })
}

/// protowire's `ConsumeVarint` (`protobuf@v1.36.11/encoding/protowire/
/// wire.go:267-365`): at most ten bytes, and the tenth carries one bit, so a
/// value wider than 64 bits is an overflow rather than a wrapped number.
/// Non-minimal encodings pass, as they do there.
///
/// The loop cannot fall through with ten bytes in hand — byte ten either has
/// no continuation bit, and returns, or exceeds 1, and overflows — so reaching
/// the end means the varint was truncated by the end of the message.
fn read_varint(bytes: &[u8]) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    for (index, byte) in bytes.iter().take(10).enumerate() {
        if index == 9 && *byte > 1 {
            return Err("protobuf varint overflows 64 bits".to_owned());
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }

    Err("protobuf varint runs past the end of the gRPC message".to_owned())
}

#[cfg(test)]
mod memory_tests {
    use super::*;

    fn next(decoder: &mut HunkDecoder) -> Bytes {
        decoder
            .next_payload()
            .expect("a well-formed message")
            .expect("a whole message")
    }

    /// Two messages of Xray's server in one DATA frame: each payload is a
    /// part of the frame, and once both are gone nothing holds it.
    #[test]
    fn a_message_whole_in_a_frame_is_not_copied() {
        for mode in [HunkMode::Single, HunkMode::Multi] {
            let first = encode_hunk(&[0x41; 8 * 1024]);
            let frame = Bytes::from([&first[..], &encode_hunk(b"next")].concat());
            let within = frame.as_ptr_range();
            let mut decoder = HunkDecoder::new(mode);
            decoder.push_chunk(frame);

            for expected in [&[0x41; 8 * 1024][..], b"next"] {
                let payload = next(&mut decoder);
                assert_eq!(payload, expected, "{mode:?}");
                assert!(within.contains(&payload.as_ptr()), "{mode:?}: copied");
            }
            assert_eq!(decoder.next_payload(), Ok(None), "{mode:?}");
            assert_eq!(decoder.buffered_len(), 0, "{mode:?}");
            assert_eq!(decoder.started.capacity(), 0, "{mode:?}");
        }
    }

    /// A message the end of a frame cuts is put together in a place of its
    /// own size, and what follows it in the last frame is a part of that.
    #[test]
    fn a_message_cut_by_a_frame_is_put_together_by_itself() {
        let long = encode_hunk(&[0x41; 40 * 1024]);
        let wire = [&long[..], &encode_hunk(b"next")].concat();
        let mut decoder = HunkDecoder::new(HunkMode::Multi);
        let mut last = Bytes::new();
        for frame in wire.chunks(16 * 1024) {
            assert_eq!(decoder.next_payload(), Ok(None));
            last = Bytes::copy_from_slice(frame);
            decoder.push_chunk(last.clone());
        }

        let payload = next(&mut decoder);
        assert_eq!(payload, [0x41; 40 * 1024][..]);
        assert_eq!(decoder.started.capacity(), 0);
        let payload = next(&mut decoder);
        assert_eq!(payload, b"next"[..]);
        assert!(last.as_ptr_range().contains(&payload.as_ptr()), "copied");
        assert_eq!(decoder.buffered_len(), 0);
    }

    /// A length is only the peer's word: a message of the largest size takes
    /// room as it arrives.
    #[test]
    fn a_long_message_takes_room_as_it_arrives() {
        let payload = vec![0x5a; MAX_HUNK_PAYLOAD_LEN];
        let wire = Bytes::from(encode_hunk(&payload));
        let mut decoder = HunkDecoder::new(HunkMode::Single);
        let mut arrived = 0;
        for frame in wire.chunks(16 * 1024) {
            assert_eq!(decoder.next_payload(), Ok(None));
            assert!(
                decoder.started.capacity() <= 2 * arrived,
                "{} B held for {arrived} B",
                decoder.started.capacity()
            );
            decoder.push_chunk(wire.slice_ref(frame));
            arrived += frame.len();
        }

        assert!(next(&mut decoder) == payload, "the payload arrived changed");
        assert_eq!(decoder.started.capacity(), 0, "nothing kept after it");
    }

    /// A message that is none stays one: nothing behind it is read as if it
    /// had been whole.
    #[test]
    fn a_broken_message_stays_broken() {
        // A payload of 2 B that says it is 100 B long, whole and in pieces.
        let broken = [0, 0, 0, 0, 4, 0x0a, 100, b'h', b'i'];
        let wire = [&broken[..], &encode_hunk(b"next")].concat();
        for piece in [wire.len(), 3] {
            let mut decoder = HunkDecoder::new(HunkMode::Single);
            let mut error = None;
            for chunk in wire.chunks(piece) {
                decoder.push(chunk);
                match decoder.next_payload() {
                    Ok(payload) => assert_eq!((payload, &error), (None, &None)),
                    Err(told) => assert_eq!(*error.get_or_insert_with(|| told.clone()), told),
                }
            }
            assert!(error.is_some(), "pieces of {piece} B");
        }
    }
}
