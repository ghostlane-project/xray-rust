use super::{
    crypto::{self, Records},
    *,
};
use crate::record_batch::{Next, OpenRecords, RecordBatch};
use crate::write_batch::{Around, SealInPlace, LEAST_IN_PLACE, MOST_IN_PLACE};
use rand::RngCore;
use std::{
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A sealed length.
const LENGTH_LEN: usize = 2 + TAG_LENGTH;
/// What a record adds to its payload: the sealed length and the payload's tag.
const OVERHEAD: usize = LENGTH_LEN + TAG_LENGTH;
/// The most plaintext one write seals, as one record: the protocol allows
/// 0xFFFF bytes in one.
const MAX_WRITE_PAYLOAD: usize = crate::write_batch::MAX_BATCH - OVERHEAD;
const _: () = assert!(MAX_WRITE_PAYLOAD <= MAX_RECORD_LENGTH);
/// The plaintext of a record that is sealed where it is: half of what a relay
/// reads at once.
const IN_PLACE_PAYLOAD: usize = 32 * 1024;

impl OpenRecords for Records {
    fn length_len(&self) -> usize {
        LENGTH_LEN
    }

    fn open_length(&mut self, sealed: &mut [u8]) -> io::Result<Option<usize>> {
        self.open(sealed)?;
        match usize::from(u16::from_be_bytes([sealed[0], sealed[1]])) {
            // Ordinary lengths are nonzero. Zero is not a clean close and
            // not an empty payload: the peer rejects it before any tag.
            0 => Err(invalid("Shadowsocks 2022 empty record")),
            length => Ok(Some(length + TAG_LENGTH)),
        }
    }

    fn open_payload(&mut self, sealed: &mut [u8]) -> io::Result<usize> {
        self.open(sealed)
    }
}

/// One bounded stream, with no background tasks. A successful write owns its
/// complete plaintext; cancellation cannot duplicate a nonce or a partial record.
pub struct ClientStream<S> {
    inner: S,
    method: Arc<Method>,
    request_salt: Zeroizing<Vec<u8>>,
    writer: Records,
    reader: Option<Records>,
    pending: Zeroizing<Vec<u8>>,
    pending_pos: usize,
    body: crate::record_buffer::RecordBuffer,
    batch: RecordBatch,
    plain_len: usize,
    plain_pos: usize,
    phase: Phase,
    failed: bool,
    eof: bool,
    write_closed: bool,
    /// A read failure held back while the bytes before it were returned;
    /// the next read reports it as it was.
    deferred: Option<io::Error>,
}
#[derive(Clone, Copy)]
enum Phase {
    Header,
    Length,
    Payload,
    Plain,
}
impl<S> ClientStream<S> {
    pub fn new(inner: S, method: Arc<Method>, target: &Target) -> io::Result<Self> {
        let mut salt = Zeroizing::new(vec![0; method.cipher.key_len()]);
        rand::rngs::OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|_| invalid("Shadowsocks 2022 random source failed"))?;
        let padding = (rand::random::<u16>() as usize % 900) + 1;
        Self::with_entropy(inner, method, target, &salt, now()?, padding, &[])
    }
    fn with_entropy(
        inner: S,
        method: Arc<Method>,
        target: &Target,
        salt: &[u8],
        timestamp: u64,
        padding: usize,
        payload: &[u8],
    ) -> io::Result<Self> {
        let mut variable = Zeroizing::new(encode_address(target)?);
        if target.network != Network::Tcp
            || (padding == 0 && payload.is_empty())
            || padding > 900
            || salt.len() != method.cipher.key_len()
        {
            return Err(invalid("invalid Shadowsocks 2022 stream request"));
        }
        variable.extend_from_slice(&(padding as u16).to_be_bytes());
        let padded_len = variable.len() + padding;
        variable.resize(padded_len, 0);
        variable.extend_from_slice(payload);
        if variable.len() > MAX_RECORD_LENGTH {
            return Err(invalid("Shadowsocks 2022 initial payload too large"));
        }
        let mut fixed = Zeroizing::new(vec![0]);
        fixed.extend_from_slice(&timestamp.to_be_bytes());
        fixed.extend_from_slice(&(variable.len() as u16).to_be_bytes());
        let mut pending = Zeroizing::new(salt.to_vec());
        for keys in method.keys.windows(2) {
            let key = crypto::derive("shadowsocks 2022 identity subkey", &keys[0], salt);
            let mut identity = crypto::identity_hash(&keys[1]);
            crypto::block(&key[..method.cipher.key_len()], &mut identity, false);
            pending.extend_from_slice(&*identity);
        }
        let mut writer = Records::new(&method, salt);
        writer.seal(&mut fixed)?;
        writer.seal(&mut variable)?;
        pending.extend_from_slice(&fixed);
        pending.extend_from_slice(&variable);
        let header_len = method.cipher.key_len() * 2 + 11 + TAG_LENGTH;
        Ok(Self {
            inner,
            method,
            request_salt: Zeroizing::new(salt.to_vec()),
            writer,
            reader: None,
            pending,
            pending_pos: 0,
            body: crate::record_buffer::RecordBuffer::new(header_len, LENGTH_LEN),
            batch: RecordBatch::default(),
            plain_len: 0,
            plain_pos: 0,
            phase: Phase::Header,
            failed: false,
            eof: false,
            write_closed: false,
            deferred: None,
        })
    }
    fn require_body(&mut self, length: usize, phase: Phase) {
        // Plaintext is erased as it is delivered, including partial reads.
        // Other phases can still contain a decrypted header/length.
        if !matches!(self.phase, Phase::Plain) {
            self.body.frame().zeroize();
        }
        self.body.advance(length);
        self.plain_len = 0;
        self.plain_pos = 0;
        self.phase = phase;
    }
    fn process_body(&mut self) -> io::Result<()> {
        match self.phase {
            Phase::Header => {
                let key_len = self.method.cipher.key_len();
                let body = self.body.frame();
                let mut reader = Records::new(&self.method, &body[..key_len]);
                let length = reader.open(&mut body[key_len..])?;
                let mut header = Cursor(&body[key_len..key_len + length]);
                if header.u8()? != 1 {
                    return Err(invalid("invalid Shadowsocks 2022 response type"));
                }
                check_time(header.u64()?, now()?)?;
                // Strict equality, not the locked peer's erroneous <= comparison.
                if header.take(key_len)? != self.request_salt.as_slice() {
                    return Err(invalid("Shadowsocks 2022 response salt mismatch"));
                }
                let initial_len = header.u16()? as usize;
                self.request_salt.zeroize();
                self.reader = Some(reader);
                // A zero initial length is the header alone. The peer reads no
                // payload and does not spend a nonce; the next frame is a length.
                if initial_len == 0 {
                    self.require_body(LENGTH_LEN, Phase::Length);
                } else {
                    self.require_body(initial_len + TAG_LENGTH, Phase::Payload);
                }
            }
            Phase::Length => {
                let reader = self.reader.as_mut().unwrap();
                match reader.open_length(self.body.frame())? {
                    Some(sealed) => {
                        self.batch.count(LENGTH_LEN + sealed);
                        self.require_body(sealed, Phase::Payload);
                    }
                    None => self.eof = true,
                }
            }
            Phase::Payload => {
                let reader = self.reader.as_mut().unwrap();
                self.plain_len = reader.open_payload(self.body.frame())?;
                self.plain_pos = 0;
                self.phase = Phase::Plain;
            }
            Phase::Plain => unreachable!(),
        }
        Ok(())
    }
}
impl<S: AsyncWrite + Unpin> ClientStream<S> {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]))
            {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(n) => self.pending_pos += n,
                Err(e) => {
                    self.failed = true;
                    return Poll::Ready(Err(e));
                }
            }
        }
        // A successfully encoded pending frame contains only wire ciphertext
        // and public headers. Keep its allocation for the next write; the
        // Zeroizing owner still wipes the full capacity when dropped.
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            let error = this.deferred.take();
            return Poll::Ready(Err(
                error.unwrap_or_else(|| invalid("Shadowsocks 2022 stream failed"))
            ));
        }
        if out.remaining() == 0 || this.eof {
            return Poll::Ready(Ok(()));
        }
        // Try to advance buffered writes, but backpressure in that direction
        // must not prevent receiving an already available response. In
        // particular both peers may be writing with full socket buffers.
        if let Poll::Ready(result) = this.drain(cx) {
            result?;
        }
        for _ in 0..16 {
            if matches!(this.phase, Phase::Plain) {
                if this.plain_pos < this.plain_len {
                    let n = out.remaining().min(this.plain_len - this.plain_pos);
                    out.put_slice(&this.body.frame()[this.plain_pos..this.plain_pos + n]);
                    crate::erase::erase(&mut this.body.frame()[this.plain_pos..this.plain_pos + n]);
                    this.plain_pos += n;
                    return Poll::Ready(Ok(()));
                }
                this.require_body(LENGTH_LEN, Phase::Length);
            }
            let share = match this.phase {
                Phase::Length => this.batch.share(out.remaining(), this.body.unread_len()),
                _ => None,
            };
            if let Some(share) = share {
                let before = out.filled().len();
                let (next, polled) = this.batch.poll_read(
                    share,
                    &mut this.inner,
                    cx,
                    out,
                    &mut this.body,
                    this.reader.as_mut().unwrap(),
                );
                match next {
                    Next::Length => {}
                    Next::Payload => this.phase = Phase::Payload,
                    Next::End => this.eof = true,
                }
                let result = ready!(polled);
                this.failed = result.is_err();
                if out.filled().len() > before {
                    this.deferred = result.err();
                    return Poll::Ready(Ok(()));
                }
                if this.eof || this.failed {
                    return Poll::Ready(result);
                }
                continue;
            }
            match ready!(this.body.poll_frame(&mut this.inner, cx)) {
                Ok(true) => {}
                Ok(false) if matches!(this.phase, Phase::Length) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                result => {
                    this.failed = true;
                    return Poll::Ready(Err(result
                        .err()
                        .unwrap_or_else(|| io::ErrorKind::UnexpectedEof.into())));
                }
            }
            if let Err(e) = this.process_body() {
                this.failed = true;
                return Poll::Ready(Err(e));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.failed || this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.drain(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = input.len().min(MAX_WRITE_PAYLOAD);
        // Reuse the owned pending frame. No plaintext temporary, growth during
        // encryption, or eager per-connection buffer allocation.
        crate::write_batch::reserve(&mut this.pending, OVERHEAD + n);
        this.pending.extend_from_slice(&(n as u16).to_be_bytes());
        let result = this.writer.seal(&mut this.pending).and_then(|_| {
            let start = this.pending.len();
            this.pending.extend_from_slice(&input[..n]);
            this.writer.seal_from(&mut this.pending, start)
        });
        if let Err(e) = result {
            this.pending.as_mut_slice().zeroize();
            this.pending.clear();
            this.failed = true;
            return Poll::Ready(Err(e));
        }
        // What was sealed leaves now: a relay flushes a quiet writer 2 ms
        // after its write, which every small request would wait. What the
        // carrier does not take yet goes ahead of the next write.
        if let Poll::Ready(Err(e)) = this.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.drain(cx))?;
        crate::write_batch::release(&mut this.pending);
        let result = ready!(Pin::new(&mut this.inner).poll_flush(cx));
        if result.is_err() {
            this.failed = true;
        }
        Poll::Ready(result)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        let this = self.get_mut();
        this.write_closed = true;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncWrite + Unpin> SealInPlace for ClientStream<S> {
    fn poll_write_in_place(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
        len: usize,
    ) -> Poll<io::Result<usize>> {
        if len < LEAST_IN_PLACE || !self.inner.is_write_vectored() {
            return self.poll_write(cx, &buffer[..len]);
        }
        let this = self.get_mut();
        if this.failed || this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.drain(cx))?;
        let len = len.min(MOST_IN_PLACE * IN_PLACE_PAYLOAD);
        let payloads = &mut buffer[..len];
        let mut around = Around::new();
        let sent = payloads
            .chunks_mut(IN_PLACE_PAYLOAD)
            .try_for_each(|payload| {
                let mut length = (payload.len() as u16).to_be_bytes();
                let tag = this.writer.seal_apart(&mut length)?;
                around.put(&length);
                around.put(&tag);
                around.payload();
                around.put(&this.writer.seal_apart(payload)?);
                Ok(())
            })
            .and_then(|()| {
                around.send(
                    &mut this.inner,
                    cx,
                    payloads,
                    IN_PLACE_PAYLOAD,
                    &mut this.pending,
                )
            });
        if sent.is_err() {
            this.failed = true;
        }
        Poll::Ready(sent.map(|()| len))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fixtures, unhex};
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn ss2022_reuses_pending_frame_after_partial_and_full_records() {
        for case in fixtures() {
            let method = Arc::new(
                Method::new(
                    case["method"].as_str().unwrap(),
                    case["password"].as_str().unwrap(),
                )
                .unwrap(),
            );
            let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
            let mut stream = ClientStream::new(tokio::io::sink(), method, &target).unwrap();
            stream.flush().await.unwrap();
            let most = crate::write_batch::MAX_SINGLE - OVERHEAD;
            stream.write_all(&vec![7; most]).await.unwrap();
            let pointer = stream.pending.as_ptr();
            let capacity = stream.pending.capacity();
            assert!(capacity <= crate::write_batch::MAX_SINGLE);
            for size in [1, 1200, most, 0, 32, most] {
                stream.flush().await.unwrap();
                // It has none while it is quiet, and the same one again.
                assert_eq!(stream.pending.capacity(), 0);
                stream.write_all(&vec![8; size]).await.unwrap();
                if size != 0 {
                    assert_eq!(stream.pending.as_ptr(), pointer);
                    assert_eq!(stream.pending.capacity(), capacity);
                }
            }
        }
    }
    #[tokio::test]
    async fn ss2022_request_and_records_match_pinned_go_including_identity_chains() {
        for case in fixtures() {
            let method = Arc::new(
                Method::new(
                    case["method"].as_str().unwrap(),
                    case["password"].as_str().unwrap(),
                )
                .unwrap(),
            );
            let salt = unhex(case["salt"].as_str().unwrap());
            let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
            let mut stream = ClientStream::with_entropy(
                Vec::new(),
                method,
                &target,
                &salt,
                1700000000,
                0,
                &unhex(case["payload"].as_str().unwrap()),
            )
            .unwrap();
            let request = unhex(case["request"].as_str().unwrap());
            assert_eq!(*stream.pending, request, "{}", case["method"]);
            // The record is on the wire with its write: nobody flushes here.
            stream.write_all(b"after-header").await.unwrap();
            assert_eq!(stream.inner[..request.len()], request);
            assert_eq!(
                stream.inner[request.len()..],
                unhex(case["nextRecord"].as_str().unwrap())
            );
        }
    }
    fn response_header(
        method: &Method,
        request_salt: &[u8],
        length: usize,
        timestamp: u64,
    ) -> (Vec<u8>, Records) {
        let mut wire = vec![0x72; method.cipher.key_len()];
        let mut cipher = Records::new(method, &wire);
        let mut header = vec![1];
        header.extend_from_slice(&timestamp.to_be_bytes());
        header.extend_from_slice(request_salt);
        header.extend_from_slice(&(length as u16).to_be_bytes());
        cipher.seal(&mut header).unwrap();
        wire.extend(header);
        (wire, cipher)
    }

    fn response(method: &Method, request_salt: &[u8], payload: &[u8], timestamp: u64) -> Vec<u8> {
        let (mut wire, mut cipher) =
            response_header(method, request_salt, payload.len(), timestamp);
        if !payload.is_empty() {
            let mut body = payload.to_vec();
            cipher.seal(&mut body).unwrap();
            wire.extend(body);
        }
        wire
    }
    #[tokio::test]
    async fn ss2022_a_waiting_stream_holds_no_room() {
        let case = &fixtures()[0];
        let method = Arc::new(
            Method::new(
                case["method"].as_str().unwrap(),
                case["password"].as_str().unwrap(),
            )
            .unwrap(),
        );
        let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
        let salt = vec![0x55; method.cipher.key_len()];
        let time = now().unwrap();
        let mut room = vec![0; 64 * 1024];
        for size in [1, 4096] {
            let (inner, mut peer) = tokio::io::duplex(1 << 16);
            let mut stream =
                ClientStream::with_entropy(inner, method.clone(), &target, &salt, time, 1, &[])
                    .unwrap();
            stream.write_all(&vec![7; size]).await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(stream.pending.capacity(), 0);

            // The header, whose length is nobody's payload, and two records.
            let (mut wire, mut records) = response_header(&method, &salt, 0, time);
            for _ in 0..2 {
                let mut length = (size as u16).to_be_bytes().to_vec();
                records.seal(&mut length).unwrap();
                let mut body = vec![9; size];
                records.seal(&mut body).unwrap();
                wire.extend([length, body].concat());
            }
            peer.write_all(&wire).await.unwrap();
            let mut received = 0;
            while received < 2 * size {
                received += stream.read(&mut room).await.unwrap();
            }
            assert_eq!(poll_once(&mut stream, &mut room), None);
            assert_eq!(stream.body.capacity(), 0);
        }
    }
    /// One poll of a read: what it brought, or `None` where it has to wait.
    fn poll_once<S: AsyncRead + Unpin>(stream: &mut S, room: &mut [u8]) -> Option<usize> {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut read = ReadBuf::new(room);
        match Pin::new(stream).poll_read(&mut cx, &mut read) {
            Poll::Ready(result) => {
                result.unwrap();
                Some(read.filled().len())
            }
            Poll::Pending => None,
        }
    }
    #[tokio::test]
    async fn ss2022_response_progresses_while_outgoing_record_is_blocked() {
        for case in fixtures() {
            let method = Arc::new(
                Method::new(
                    case["method"].as_str().unwrap(),
                    case["password"].as_str().unwrap(),
                )
                .unwrap(),
            );
            let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
            let salt = vec![0x55; method.cipher.key_len()];
            let time = now().unwrap();
            let (inner, mut peer) = tokio::io::duplex(4096);
            let mut client =
                ClientStream::with_entropy(inner, method.clone(), &target, &salt, time, 1, &[])
                    .unwrap();
            let mut expected = client.pending.to_vec();
            client.write_all(&[7; 8192]).await.unwrap();
            expected.extend_from_slice(&client.pending);
            peer.write_all(&response(&method, &salt, b"response", time))
                .await
                .unwrap();
            let mut output = [0; 8];
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                client.read_exact(&mut output),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&output, b"response");
            assert!(client.pending_pos < client.pending.len());
            let mut actual = vec![0; expected.len()];
            let (flushed, read) = tokio::join!(client.flush(), peer.read_exact(&mut actual));
            flushed.unwrap();
            read.unwrap();
            assert_eq!(actual, expected);
        }
    }
    #[tokio::test]
    async fn ss2022_response_fragments_cancellation_binding_and_authentication() {
        for case in fixtures() {
            let method = Arc::new(
                Method::new(
                    case["method"].as_str().unwrap(),
                    case["password"].as_str().unwrap(),
                )
                .unwrap(),
            );
            let target = Target::new(
                TargetAddr::Ip("192.0.2.8".parse().unwrap()),
                443,
                Network::Tcp,
            );
            let salt = vec![0x55; method.cipher.key_len()];
            for scenario in 0..5 {
                let mut response_salt = salt.clone();
                if scenario == 1 {
                    response_salt[0] -= 1;
                }
                let time = now().unwrap();
                let mut wire = response(
                    &method,
                    &response_salt,
                    b"server payload",
                    if scenario == 2 { time - 31 } else { time },
                );
                if scenario == 3 {
                    let last = wire.len() - 1;
                    wire[last] ^= 1;
                }
                if scenario == 4 {
                    wire.pop();
                }
                let (client, mut peer) = tokio::io::duplex(4096);
                let mut stream = ClientStream::with_entropy(
                    client,
                    method.clone(),
                    &target,
                    &salt,
                    time,
                    1,
                    &[],
                )
                .unwrap();
                stream.flush().await.unwrap();
                peer.write_all(&wire[..1]).await.unwrap();
                let mut read = [0; 14];
                assert!(tokio::time::timeout(
                    std::time::Duration::from_millis(1),
                    stream.read_exact(&mut read)
                )
                .await
                .is_err());
                peer.write_all(&wire[1..]).await.unwrap();
                peer.shutdown().await.unwrap();
                if scenario == 0 {
                    stream.read_exact(&mut read).await.unwrap();
                    assert_eq!(&read, b"server payload");
                    assert_eq!(stream.read(&mut read).await.unwrap(), 0);
                } else {
                    assert!(stream.read_exact(&mut read).await.is_err());
                    assert!(stream.read(&mut read).await.is_err());
                }
            }
        }
    }
    #[tokio::test]
    async fn ss2022_sealed_in_place_it_opens_and_a_relays_read_is_one_write() {
        use crate::write_batch::{wire::Wire, write_in_place};
        for case in fixtures() {
            let method = Arc::new(
                Method::new(
                    case["method"].as_str().unwrap(),
                    case["password"].as_str().unwrap(),
                )
                .unwrap(),
            );
            let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
            let salt = vec![0x33; method.cipher.key_len()];
            let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
            for read in [LEAST_IN_PLACE - 1, LEAST_IN_PLACE, 64 * 1024, data.len()] {
                for takes in [
                    vec![],
                    vec![70, 0, 0, 9_000, 0, 1, 0],
                    vec![40_000, 0, 30, 0],
                ] {
                    let mut stream = ClientStream::with_entropy(
                        Wire::default(),
                        method.clone(),
                        &target,
                        &salt,
                        now().unwrap(),
                        1,
                        &[],
                    )
                    .unwrap();
                    let header = stream.pending.len();
                    let whole = takes.is_empty();
                    stream.inner.takes.extend(takes);
                    write_in_place(&mut stream, &data, read);
                    if whole && read == 64 * 1024 {
                        // The header, and a write for each read.
                        assert_eq!(stream.inner.writes.len(), 1 + data.len().div_ceil(read));
                    }
                    let mut records = Records::new(&method, &salt);
                    for _ in 0..2 {
                        records.next().unwrap(); // the request's two header records
                    }
                    let mut wire = std::mem::take(&mut stream.inner.taken);
                    let (mut rest, mut out) = (&mut wire[header..], Vec::new());
                    while !rest.is_empty() {
                        let (length, body) = rest.split_at_mut(LENGTH_LEN);
                        records.open(length).unwrap();
                        let size = usize::from(u16::from_be_bytes([length[0], length[1]]));
                        let (body, next) = body.split_at_mut(size + TAG_LENGTH);
                        records.open(body).unwrap();
                        out.extend_from_slice(&body[..size]);
                        rest = next;
                    }
                    assert!(out == data, "{read}");
                }
            }
        }
    }

    #[tokio::test]
    async fn ss2022_seals_a_bulk_write_as_one_record_and_keeps_no_room_for_it() {
        for case in fixtures() {
            let method = Arc::new(
                Method::new(
                    case["method"].as_str().unwrap(),
                    case["password"].as_str().unwrap(),
                )
                .unwrap(),
            );
            let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
            let salt = vec![0x33; method.cipher.key_len()];
            let (inner, mut peer) = tokio::io::duplex(1 << 20);
            let mut stream = ClientStream::with_entropy(
                inner,
                method.clone(),
                &target,
                &salt,
                now().unwrap(),
                1,
                &[],
            )
            .unwrap();
            let header = stream.pending.len();
            stream.flush().await.unwrap();
            let input: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
            let n = stream.write(&input).await.unwrap();
            assert_eq!(n, MAX_WRITE_PAYLOAD);
            assert!(stream.pending.capacity() <= crate::write_batch::MAX_BATCH);
            stream.write_all(&input[n..]).await.unwrap();
            stream.flush().await.unwrap();
            assert!(stream.pending.capacity() <= crate::write_batch::MAX_SINGLE);
            stream.shutdown().await.unwrap();

            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            let mut records = Records::new(&method, &salt);
            for _ in 0..2 {
                records.next().unwrap(); // the request's two header records
            }
            let (mut rest, mut out) = (&mut wire[header..], Vec::new());
            while !rest.is_empty() {
                let (length, body) = rest.split_at_mut(2 + TAG_LENGTH);
                records.open(length).unwrap();
                let size = usize::from(u16::from_be_bytes([length[0], length[1]]));
                let (body, next) = body.split_at_mut(size + TAG_LENGTH);
                records.open(body).unwrap();
                out.extend_from_slice(&body[..size]);
                rest = next;
            }
            assert_eq!(out, input);
        }
    }
    /// A carrier that has `wire` to give, at most `piece` bytes a read.
    struct Given {
        wire: Vec<u8>,
        given: usize,
        piece: usize,
        reads: usize,
    }

    impl AsyncRead for Given {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = &mut *self;
            this.reads += 1;
            let rest = &this.wire[this.given..];
            let n = rest.len().min(out.remaining()).min(this.piece);
            out.put_slice(&rest[..n]);
            this.given += n;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Given {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A client that is given a response of `payloads`, changed on the wire
    /// by `change`, with the offsets where a record ends.
    fn answered(
        case: &serde_json::Value,
        payloads: &[Vec<u8>],
        piece: usize,
        change: impl FnOnce(&mut Vec<u8>, &[usize]),
    ) -> ClientStream<Given> {
        let method = Arc::new(
            Method::new(
                case["method"].as_str().unwrap(),
                case["password"].as_str().unwrap(),
            )
            .unwrap(),
        );
        let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
        let salt = vec![0x55; method.cipher.key_len()];
        let time = now().unwrap();
        let (mut wire, mut records) = response_header(&method, &salt, 0, time);
        let mut ends = vec![wire.len()];
        for payload in payloads {
            let mut length = (payload.len() as u16).to_be_bytes().to_vec();
            records.seal(&mut length).unwrap();
            wire.extend(length);
            let mut payload = payload.clone();
            records.seal(&mut payload).unwrap();
            wire.extend(payload);
            ends.push(wire.len());
        }
        change(&mut wire, &ends);
        let carrier = Given {
            wire,
            given: 0,
            piece,
            reads: 0,
        };
        ClientStream::with_entropy(carrier, method, &target, &salt, time, 1, &[]).unwrap()
    }

    /// Everything a stream gives a large room, and how it ends.
    async fn read_all(stream: &mut ClientStream<Given>) -> (Vec<u8>, io::Result<()>) {
        let mut room = vec![0; 128 * 1024];
        let mut received = Vec::new();
        loop {
            match stream.read(&mut room).await {
                Ok(0) => return (received, Ok(())),
                Ok(n) => received.extend_from_slice(&room[..n]),
                Err(error) => return (received, Err(error)),
            }
        }
    }

    #[tokio::test]
    async fn ss2022_long_records_are_opened_in_the_readers_room_by_few_reads() {
        let payload: Vec<u8> = (0..500_000u32).map(|i| (i % 251) as u8).collect();
        for case in fixtures() {
            // What a server sends that reads 8, 32 or almost 64 KiB at once.
            for (record, reads) in [(8_192, 12), (32_768, 12), (65_535, 20)] {
                let payloads: Vec<_> = payload.chunks(record).map(<[u8]>::to_vec).collect();
                let mut stream = answered(&case, &payloads, usize::MAX, |_, _| {});
                let (received, end) = read_all(&mut stream).await;
                end.unwrap();
                assert!(received == payload);
                assert!(
                    stream.inner.reads <= reads,
                    "{} reads for records of {record}",
                    stream.inner.reads
                );
            }
        }
    }

    /// Whatever the carrier's reads bring, and wherever it ends.
    #[tokio::test]
    async fn ss2022_a_record_cut_by_a_read_is_taken_up_again() {
        let case = &fixtures()[0];
        let payloads = [vec![7; 1_500], vec![8; 1], vec![9; 2], vec![10; 1_300]];
        for piece in 1..3_000 {
            let mut stream = answered(case, &payloads, piece, |_, _| {});
            let (received, end) = read_all(&mut stream).await;
            end.unwrap();
            assert!(received == payloads.concat(), "{piece} bytes a read");
        }
        for cut in 0..2_900 {
            let mut whole = None;
            let mut stream = answered(case, &payloads, usize::MAX, |wire, ends| {
                let cut = ends[0] + cut.min(ends[4] - ends[0]);
                wire.truncate(cut);
                whole = ends.iter().position(|&end| end == cut);
            });
            let (received, end) = read_all(&mut stream).await;
            match whole {
                Some(records) => {
                    end.unwrap();
                    assert!(received == payloads[..records].concat(), "ended at {cut}");
                }
                None => {
                    assert_eq!(end.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                    assert!(payloads.concat().starts_with(&received));
                }
            }
        }
    }

    /// A forged record behind good ones fails the read after them, and
    /// neither it nor the stream after it passes for the end.
    #[tokio::test]
    async fn ss2022_a_forged_record_in_a_large_room_is_a_failure() {
        for case in fixtures() {
            let payloads: Vec<_> = (0..4).map(|index| vec![index; 2_000]).collect();
            for forged in 0..4 {
                let mut stream = answered(&case, &payloads, usize::MAX, |wire, ends| {
                    wire[ends[forged + 1] - 1] ^= 1;
                });
                let (received, end) = read_all(&mut stream).await;
                assert!(received == payloads[..forged].concat());
                assert_eq!(end.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert!(stream.read(&mut [0; 8]).await.is_err());
            }
        }
    }

    #[tokio::test]
    async fn ss2022_partial_flush_resumes_without_record_reencryption() {
        let method =
            Arc::new(Method::new("2022-blake3-aes-128-gcm", &STANDARD.encode([1; 16])).unwrap());
        let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
        let (client, mut peer) = tokio::io::duplex(1);
        let mut stream =
            ClientStream::with_entropy(client, method, &target, &[4; 16], now().unwrap(), 1, &[])
                .unwrap();
        let expected = stream.pending.to_vec();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1), stream.flush())
                .await
                .is_err()
        );
        let (write, bytes) = tokio::join!(stream.flush(), async {
            let mut bytes = vec![0; expected.len()];
            peer.read_exact(&mut bytes).await.unwrap();
            bytes
        });
        write.unwrap();
        assert_eq!(bytes, expected);
    }

    #[tokio::test]
    async fn ss2022_tcp_length_boundaries() {
        for case in fixtures() {
            let method = Arc::new(
                Method::new(
                    case["method"].as_str().unwrap(),
                    case["password"].as_str().unwrap(),
                )
                .unwrap(),
            );
            let request_salt = vec![0x55; method.cipher.key_len()];
            let target = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp);
            let time = now().unwrap();
            for (initial, later, invalid_zero) in [
                (b"".as_slice(), b"".as_slice(), false), // Header-only close.
                (b"", b"ordinary", false),               // Nonce follows the header.
                (b"header", b"record", true),            // Error after valid payload.
            ] {
                let (mut wire, mut records) =
                    response_header(&method, &request_salt, initial.len(), time);
                if !initial.is_empty() {
                    let mut body = initial.to_vec();
                    records.seal(&mut body).unwrap();
                    wire.extend(body);
                }
                if !later.is_empty() {
                    let mut length = (later.len() as u16).to_be_bytes().to_vec();
                    records.seal(&mut length).unwrap();
                    wire.extend(length);
                    let mut body = later.to_vec();
                    records.seal(&mut body).unwrap();
                    wire.extend(body);
                }
                if invalid_zero {
                    let mut length = vec![0, 0];
                    records.seal(&mut length).unwrap();
                    wire.extend(length);
                }

                let (client, mut peer) = tokio::io::duplex(4096);
                let mut stream = ClientStream::with_entropy(
                    client,
                    method.clone(),
                    &target,
                    &request_salt,
                    time,
                    1,
                    &[],
                )
                .unwrap();
                stream.flush().await.unwrap();
                peer.write_all(&wire).await.unwrap();
                peer.shutdown().await.unwrap();
                let mut payload = vec![];
                let result = stream.read_to_end(&mut payload).await;
                assert_eq!(payload, [initial, later].concat());
                if invalid_zero {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                    assert!(stream.read(&mut [0]).await.is_err());
                } else {
                    assert_eq!(result.unwrap(), payload.len());
                    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
                }
            }
        }
    }
}
