use super::{Method, Records, MAX_PAYLOAD_LENGTH, MAX_WRITE_PAYLOAD, TAG_LENGTH};
use crate::record_batch::{Next, OpenRecords, RecordBatch};
use crate::shadowsocks::address;
use crate::write_batch::{Around, SealInPlace, LEAST_IN_PLACE, MOST_IN_PLACE};
use rand::RngCore;
use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_routing::{Network, Target};
use zeroize::{Zeroize, Zeroizing};

/// A whole record as this stream writes it: sealed length, payload and tag.
const MAX_RECORD: usize = 2 + 2 * TAG_LENGTH + MAX_WRITE_PAYLOAD;
/// The most records one write seals.
const WRITE_BATCH_RECORDS: usize = crate::write_batch::MAX_BATCH / MAX_RECORD;
/// A sealed length.
const LENGTH_LEN: usize = 2 + TAG_LENGTH;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl OpenRecords for Records {
    fn length_len(&self) -> usize {
        LENGTH_LEN
    }

    fn open_length(&mut self, sealed: &mut [u8]) -> io::Result<Option<usize>> {
        self.open(sealed)?;
        match usize::from(u16::from_be_bytes([sealed[0], sealed[1]])) {
            // Xray's reader ends the stream at an empty record and never
            // reads past it (`common/crypto/auth.go`).
            0 => Ok(None),
            length if length > MAX_PAYLOAD_LENGTH => {
                Err(invalid("Shadowsocks AEAD record exceeds 0x3FFF"))
            }
            length => Ok(Some(length + TAG_LENGTH)),
        }
    }

    fn open_payload(&mut self, sealed: &mut [u8]) -> io::Result<usize> {
        self.open(sealed)
    }
}

/// One bounded client stream with no background tasks. As in Xray-core's
/// `WriteTCPRequest`, the request is the salt followed by a record carrying
/// only the target address; payload records follow. The response is the
/// server's salt and a record stream bound to it. A successful write owns its
/// complete plaintext; cancellation cannot duplicate a nonce or a record.
pub struct ClientStream<S> {
    inner: S,
    method: Arc<Method>,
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
    Salt,
    Length,
    Payload,
    Plain,
}

impl<S> ClientStream<S> {
    pub fn new(inner: S, method: Arc<Method>, target: &Target) -> io::Result<Self> {
        let mut salt = Zeroizing::new(vec![0; method.cipher.key_len()]);
        rand::rngs::OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|_| invalid("Shadowsocks random source failed"))?;
        Self::with_salt(inner, method, target, &salt)
    }

    fn with_salt(inner: S, method: Arc<Method>, target: &Target, salt: &[u8]) -> io::Result<Self> {
        if target.network != Network::Tcp || salt.len() != method.cipher.key_len() {
            return Err(invalid("invalid Shadowsocks AEAD stream request"));
        }
        let mut header = Zeroizing::new(address::encode(target)?);
        let mut writer = Records::new(&method, salt);
        let mut pending = Zeroizing::new(Vec::with_capacity(
            salt.len() + 2 + 2 * TAG_LENGTH + header.len() + TAG_LENGTH,
        ));
        pending.extend_from_slice(salt);
        let start = pending.len();
        pending.extend_from_slice(&(header.len() as u16).to_be_bytes());
        writer.seal_from(&mut pending, start)?;
        writer.seal(&mut header)?;
        pending.extend_from_slice(&header);
        Ok(Self {
            inner,
            method: method.clone(),
            writer,
            reader: None,
            pending,
            pending_pos: 0,
            body: crate::record_buffer::RecordBuffer::new(method.cipher.key_len(), LENGTH_LEN),
            batch: RecordBatch::default(),
            plain_len: 0,
            plain_pos: 0,
            phase: Phase::Salt,
            failed: false,
            eof: false,
            write_closed: false,
            deferred: None,
        })
    }

    fn require_body(&mut self, length: usize, phase: Phase) {
        // Plaintext is erased as it is delivered, including partial reads.
        // Other phases can still contain a decrypted length.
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
            Phase::Salt => {
                self.reader = Some(Records::new(&self.method, self.body.frame()));
                self.require_body(LENGTH_LEN, Phase::Length);
            }
            Phase::Length => {
                let reader = self.reader.as_mut().unwrap();
                match reader.open_length(self.body.frame())? {
                    Some(sealed) => {
                        self.batch.count(LENGTH_LEN + sealed);
                        self.require_body(sealed, Phase::Payload);
                    }
                    None => {
                        self.body.frame().zeroize();
                        self.eof = true;
                    }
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
        // Pending holds only ciphertext and the public salt. Keep the
        // allocation; the Zeroizing owner wipes its capacity on drop.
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
                error.unwrap_or_else(|| invalid("Shadowsocks AEAD stream failed"))
            ));
        }
        if out.remaining() == 0 || this.eof {
            return Poll::Ready(Ok(()));
        }
        // Advance buffered writes without letting their backpressure block
        // an already available response.
        if let Poll::Ready(result) = this.drain(cx) {
            result?;
        }
        // Every record already here is delivered while the caller has room,
        // or whole ones by one read into it; what stops the loop after some
        // bytes were delivered (no more data, an error, the end) returns
        // those bytes first. A failure is then reported by the next read.
        let start = out.filled().len();
        let delivered = |out: &ReadBuf<'_>| out.filled().len() > start;
        let mut result = Ok(());
        for _ in 0..16 {
            if matches!(this.phase, Phase::Plain) {
                if this.plain_pos < this.plain_len {
                    let n = out.remaining().min(this.plain_len - this.plain_pos);
                    out.put_slice(&this.body.frame()[this.plain_pos..this.plain_pos + n]);
                    crate::erase::erase(&mut this.body.frame()[this.plain_pos..this.plain_pos + n]);
                    this.plain_pos += n;
                    if out.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                this.require_body(LENGTH_LEN, Phase::Length);
            }
            let share = match this.phase {
                Phase::Length => this.batch.share(out.remaining(), this.body.unread_len()),
                _ => None,
            };
            let before = out.filled().len();
            let step = if let Some(share) = share {
                let (next, step) = this.batch.poll_read(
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
                step
            } else {
                this.body
                    .poll_frame(&mut this.inner, cx)
                    .map(|ready| match ready {
                        Ok(true) => this.process_body(),
                        Ok(false) if matches!(this.phase, Phase::Length) => {
                            this.eof = true;
                            Ok(())
                        }
                        Ok(false) => Err(io::ErrorKind::UnexpectedEof.into()),
                        Err(e) => Err(e),
                    })
            };
            match step {
                Poll::Pending if delivered(out) => break,
                Poll::Pending => return Poll::Pending,
                // A read into the room took as many whole records as fit: a
                // piece of the next one would have to be copied.
                Poll::Ready(Ok(())) if this.eof || out.filled().len() > before => break,
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    this.failed = true;
                    result = Err(e);
                    break;
                }
            }
        }
        if delivered(out) || this.eof {
            this.deferred = result.err();
            return Poll::Ready(Ok(()));
        }
        if result.is_ok() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(result)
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
        // Never emit an empty record: Xray's reader treats it as end of stream.
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Several records go out in one write, as Xray's writer hands every
        // record of one read to a single writev; each is the size it was.
        let n = input.len().min(WRITE_BATCH_RECORDS * MAX_WRITE_PAYLOAD);
        let records = n.div_ceil(MAX_WRITE_PAYLOAD);
        crate::write_batch::reserve(&mut this.pending, records * (2 + 2 * TAG_LENGTH) + n);
        let result = input[..n].chunks(MAX_WRITE_PAYLOAD).try_for_each(|chunk| {
            let start = this.pending.len();
            this.pending
                .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            this.writer.seal_from(&mut this.pending, start)?;
            let start = this.pending.len();
            this.pending.extend_from_slice(chunk);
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
        let len = len.min(MOST_IN_PLACE * MAX_WRITE_PAYLOAD);
        let payloads = &mut buffer[..len];
        let mut around = Around::new();
        let sent = payloads
            .chunks_mut(MAX_WRITE_PAYLOAD)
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
                    MAX_WRITE_PAYLOAD,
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
    use super::super::tests::{fixtures, method, unhex};
    use super::*;
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xray_routing::TargetAddr;

    fn target() -> Target {
        Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Tcp)
    }

    #[tokio::test]
    async fn request_records_and_chunking_match_pinned_go() {
        for case in fixtures() {
            let request = unhex(case["request"].as_str().unwrap());
            let salt = &request[..case["saltLength"].as_u64().unwrap() as usize];
            let mut stream =
                ClientStream::with_salt(Vec::new(), method(&case), &target(), salt).unwrap();
            assert_eq!(*stream.pending, request, "{}", case["method"]);
            // The record is on the wire with its write: nobody flushes here.
            stream.write_all(b"after-header").await.unwrap();
            assert_eq!(stream.inner[..request.len()], request);
            assert_eq!(
                stream.inner[request.len()..],
                unhex(case["nextRecord"].as_str().unwrap())
            );
            // Capture one 20000-byte write the way Xray's writer splits it.
            let (inner, mut peer) = tokio::io::duplex(1 << 16);
            let mut stream =
                ClientStream::with_salt(inner, method(&case), &target(), salt).unwrap();
            stream.write_all(b"after-header").await.unwrap();
            stream.write_all(&[0x5a; 20000]).await.unwrap();
            stream.flush().await.unwrap();
            drop(stream);
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            let large = &wire[request.len() + 12 + 2 + 2 * TAG_LENGTH..];
            assert_eq!(
                large.len() as u64,
                case["largeWriteLength"].as_u64().unwrap()
            );
            assert_eq!(
                Sha256::digest(large).to_vec(),
                unhex(case["largeWriteSha256"].as_str().unwrap())
            );
        }
    }

    #[tokio::test]
    async fn go_response_ends_at_empty_record_without_reading_further() {
        for case in fixtures() {
            let (inner, mut peer) = tokio::io::duplex(1 << 16);
            let mut stream = ClientStream::new(inner, method(&case), &target()).unwrap();
            stream.flush().await.unwrap();
            let response = unhex(case["response"].as_str().unwrap());
            // Byte-at-a-time delivery exercises every partial-frame state.
            for byte in &response {
                peer.write_all(&[*byte]).await.unwrap();
            }
            let mut out = Vec::new();
            stream.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"server payload");
            assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0);
        }
    }

    fn response(method: &Method, records: &[&[u8]]) -> Vec<u8> {
        let salt = vec![0x72; method.cipher.key_len()];
        let mut cipher = Records::new(method, &salt);
        let mut wire = salt;
        for record in records {
            let mut length = (record.len() as u16).to_be_bytes().to_vec();
            cipher.seal(&mut length).unwrap();
            wire.extend(length);
            let mut body = record.to_vec();
            cipher.seal(&mut body).unwrap();
            wire.extend(body);
        }
        wire
    }

    #[tokio::test]
    async fn response_faults_fail_closed_and_clean_eof_is_accepted() {
        for case in fixtures() {
            let method = method(&case);
            let big = vec![1; MAX_PAYLOAD_LENGTH];
            for scenario in 0..6 {
                let mut wire = match scenario {
                    4 => response(&method, &[&big, &[2; MAX_PAYLOAD_LENGTH + 1]]),
                    _ => response(&method, &[b"server payload", &big]),
                };
                match scenario {
                    1 => {
                        let last = wire.len() - 1;
                        wire[last] ^= 1;
                    }
                    2 => {
                        wire.pop();
                    }
                    3 => wire[0] ^= 1,
                    5 => wire.truncate(method.cipher.key_len() - 1),
                    _ => {}
                }
                let (inner, mut peer) = tokio::io::duplex(1 << 16);
                let mut stream = ClientStream::with_salt(
                    inner,
                    method.clone(),
                    &target(),
                    &vec![4; method.cipher.key_len()],
                )
                .unwrap();
                stream.flush().await.unwrap();
                let (_, read) = tokio::join!(
                    async {
                        peer.write_all(&wire).await.unwrap();
                        peer.shutdown().await.unwrap();
                    },
                    async {
                        let mut out = Vec::new();
                        stream.read_to_end(&mut out).await.map(|_| out)
                    }
                );
                if scenario == 0 {
                    let out = read.unwrap();
                    assert_eq!(&out[..14], b"server payload");
                    assert_eq!(out.len(), 14 + MAX_PAYLOAD_LENGTH);
                } else {
                    assert!(read.is_err(), "scenario {scenario}");
                    assert!(stream.read(&mut [0; 8]).await.is_err());
                }
            }
        }
    }

    #[tokio::test]
    async fn pending_frame_is_reused_and_empty_writes_emit_nothing() {
        let case = &fixtures()[0];
        let mut stream = ClientStream::new(tokio::io::sink(), method(case), &target()).unwrap();
        stream.flush().await.unwrap();
        stream.write_all(&[7; MAX_WRITE_PAYLOAD]).await.unwrap();
        assert_eq!(MAX_RECORD, 8192);
        assert_eq!(stream.pending.capacity(), MAX_RECORD);
        let pointer = stream.pending.as_ptr();
        for size in [1, 1200, MAX_WRITE_PAYLOAD, 32] {
            stream.flush().await.unwrap();
            stream.write_all(&vec![8; size]).await.unwrap();
            assert_eq!(stream.pending.as_ptr(), pointer);
        }
        stream.flush().await.unwrap();
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        assert!(stream.pending.is_empty());
        let udp = Target::new(TargetAddr::Domain("example.test".into()), 443, Network::Udp);
        assert!(ClientStream::new(tokio::io::sink(), method(case), &udp).is_err());
    }

    #[tokio::test]
    async fn a_waiting_stream_holds_no_room() {
        let case = &fixtures()[0];
        let method = method(case);
        let mut room = vec![0; 64 * 1024];
        for size in [1, 4096] {
            let (inner, mut peer) = tokio::io::duplex(1 << 16);
            let mut stream = ClientStream::new(inner, method.clone(), &target()).unwrap();
            stream.write_all(&vec![7; size]).await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(stream.pending.capacity(), 0);
            let record = vec![9; size];
            let wire = response(&method, &[&record, &record]);
            peer.write_all(&wire).await.unwrap();
            let mut received = 0;
            while received < 2 * size {
                received += stream.read(&mut room).await.unwrap();
            }
            let mut read = ReadBuf::new(&mut room);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(Pin::new(&mut stream)
                .poll_read(&mut cx, &mut read)
                .is_pending());
            assert_eq!(stream.body.capacity(), 0);
        }
    }

    #[tokio::test]
    async fn one_write_seals_a_batch_of_records_that_the_reader_decodes() {
        for case in fixtures() {
            let method = method(&case);
            let (inner, peer) = tokio::io::duplex(1 << 20);
            let mut stream = ClientStream::new(inner, method.clone(), &target()).unwrap();
            stream.flush().await.unwrap();
            let input: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
            // One call takes at most the batch, sealed into one buffer.
            let n = stream.write(&input).await.unwrap();
            assert_eq!(n, WRITE_BATCH_RECORDS * MAX_WRITE_PAYLOAD);
            assert!(stream.pending.capacity() <= WRITE_BATCH_RECORDS * MAX_RECORD);
            stream.write_all(&input[n..]).await.unwrap();
            stream.flush().await.unwrap();
            // A flushed flow keeps no room.
            assert_eq!(stream.pending.capacity(), 0);
            stream.shutdown().await.unwrap();
            drop(stream);
            // The request is a salt and records, the shape of a response:
            // the reader decodes the address record and then every byte.
            let peer = tokio::io::join(peer, tokio::io::sink());
            let mut reader = ClientStream::new(peer, method, &target()).unwrap();
            let mut out = Vec::new();
            let mut room = vec![0; 1 << 17];
            loop {
                match reader.read(&mut room).await.unwrap() {
                    0 => break,
                    n => out.extend_from_slice(&room[..n]),
                }
            }
            let header = address::encode(&target()).unwrap();
            assert_eq!(&out[..header.len()], &header[..]);
            assert!(out[header.len()..] == input[..]);
        }
    }

    /// What is sealed where it is, is what a copy of it is sealed to, and a
    /// relay's read leaves in one write.
    #[test]
    fn sealed_in_place_it_is_the_same_wire_in_fewer_writes() {
        use crate::write_batch::{wire::Wire, write_in_place};
        for case in fixtures() {
            let method = method(&case);
            let salt = vec![0x5A; method.cipher.key_len()];
            let stream = || {
                ClientStream::with_salt(Wire::default(), method.clone(), &target(), &salt).unwrap()
            };
            let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
            for len in [
                100,
                LEAST_IN_PLACE,
                MAX_WRITE_PAYLOAD + 1,
                64 * 1024,
                data.len(),
            ] {
                let mut copied = stream();
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let mut at = 0;
                while at < len {
                    let Poll::Ready(Ok(taken)) =
                        Pin::new(&mut copied).poll_write(&mut cx, &data[at..len])
                    else {
                        panic!("the write");
                    };
                    at += taken;
                }
                for takes in [
                    vec![],
                    vec![70, 0, 0, 9_000, 0, 1, 0],
                    vec![40_000, 0, 30, 0],
                ] {
                    let mut sealed = stream();
                    sealed.inner.takes.extend(takes.iter().copied());
                    write_in_place(&mut sealed, &data[..len], len);
                    assert!(sealed.inner.taken == copied.inner.taken, "{len} {takes:?}");
                }
            }
            let mut sealed = stream();
            write_in_place(&mut sealed, &data[..64 * 1024], 64 * 1024);
            // The header, and all of it.
            assert_eq!(sealed.inner.writes.len(), 2);
        }
    }

    async fn buffered(wire: &[u8]) -> ClientStream<tokio::io::DuplexStream> {
        let case = &fixtures()[0];
        let (inner, mut peer) = tokio::io::duplex(1 << 20);
        let salt = vec![4; method(case).cipher.key_len()];
        let mut stream = ClientStream::with_salt(inner, method(case), &target(), &salt).unwrap();
        stream.flush().await.unwrap();
        peer.write_all(wire).await.unwrap();
        peer.shutdown().await.unwrap();
        stream
    }

    #[tokio::test]
    async fn a_read_returns_every_buffered_record_it_has_room_for() {
        let method = method(&fixtures()[0]);
        let records: Vec<Vec<u8>> = (0..12u8).map(|i| vec![i; 3000 + i as usize]).collect();
        let refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
        let plain = records.concat();
        let wire = response(&method, &refs);
        // A large room takes them all at once, a small one as many whole ones
        // as fit, going by the length of the first: each is a byte longer.
        for (room, fit) in [(1 << 17, 12), (20_000, 5), (10_000, 2), (3_100, 1)] {
            let mut stream = buffered(&wire).await;
            let mut buf = vec![0; room];
            let mut out = Vec::new();
            let n = stream.read(&mut buf).await.unwrap();
            assert!(
                n <= room && n >= records[..fit].concat().len(),
                "room {room}"
            );
            out.extend_from_slice(&buf[..n]);
            stream.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, plain, "room {room}");
        }
    }

    /// A read may end anywhere, so also inside a record whose sealed length
    /// it took whole. A payload of one or two bytes is then no longer than a
    /// sealed length would be, and a sender that cuts 32 KiB at the largest
    /// record leaves two bytes each time.
    #[tokio::test]
    async fn a_record_cut_by_a_read_is_taken_up_again_whatever_its_length() {
        let method = method(&fixtures()[0]);
        let salt = method.cipher.key_len();
        for length in [1, 2, 3, 100] {
            let records = [vec![7; 1000], vec![8; length], vec![9; 1000]];
            let wire = response(&method, &records.each_ref().map(Vec::as_slice));
            let ends = records.iter().scan(salt, |end, record| {
                *end += 2 + 2 * TAG_LENGTH + record.len();
                Some(*end)
            });
            let ends: Vec<usize> = std::iter::once(salt).chain(ends).collect();
            for cut in 1..wire.len() {
                // The whole of it in two reads, and then what came before the
                // cut alone: an end inside a record is no clean one.
                for (rest, whole) in [(&wire[cut..], true), (&[][..], false)] {
                    let carrier = tokio::io::join((&wire[..cut]).chain(rest), tokio::io::sink());
                    let mut stream = ClientStream::new(carrier, method.clone(), &target()).unwrap();
                    let mut room = vec![0; 32 * 1024];
                    let mut out = Vec::new();
                    let end = loop {
                        match stream.read(&mut room).await {
                            Ok(0) => break Ok(()),
                            Ok(n) => out.extend_from_slice(&room[..n]),
                            Err(error) => break Err(error.kind()),
                        }
                    };
                    if whole {
                        assert_eq!(end, Ok(()), "{length} bytes, cut at {cut}");
                        assert!(out == records.concat(), "{length} bytes, cut at {cut}");
                    } else {
                        let clean = ends.contains(&cut);
                        let expected = if clean {
                            Ok(())
                        } else {
                            Err(io::ErrorKind::UnexpectedEof)
                        };
                        assert_eq!(end, expected, "{length} bytes, ended at {cut}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn one_read_leaves_the_end_of_a_large_room_alone_and_nothing_is_lost() {
        // The first record comes through the record buffer, and what follows
        // it by one read of the carrier.
        const MOST: usize = 3_000 + 66 * 1024;
        let method = method(&fixtures()[0]);
        let records: Vec<Vec<u8>> = (0..80u8).map(|i| vec![i; 3000 + i as usize]).collect();
        let refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
        let mut stream = buffered(&response(&method, &refs)).await;
        let mut buf = vec![0xee; 1 << 17];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 60_000 && n <= MOST, "{n}");
        assert!(buf[MOST..].iter().all(|&b| b == 0xee));
        let mut out = buf[..n].to_vec();
        loop {
            match stream.read(&mut buf).await.unwrap() {
                0 => break,
                n => {
                    assert!(n <= MOST);
                    out.extend_from_slice(&buf[..n]);
                }
            }
        }
        assert!(out == records.concat());
    }

    #[tokio::test]
    async fn a_bad_later_record_fails_the_read_after_the_bytes_before_it() {
        let method = method(&fixtures()[0]);
        let first = vec![1; 1000];
        let second = vec![2; 2000];
        let wire = response(&method, &[&first, &second]);
        for room in [1 << 17, 8_000] {
            for (forged, truncated) in [(true, false), (false, true)] {
                let mut wire = wire.clone();
                if forged {
                    *wire.last_mut().unwrap() ^= 1;
                }
                if truncated {
                    wire.pop();
                }
                let mut stream = buffered(&wire).await;
                let mut buf = vec![0; room];
                assert_eq!(stream.read(&mut buf).await.unwrap(), first.len());
                assert_eq!(buf[..first.len()], first[..]);
                // The held-back failure is the one a read of that record
                // alone reports, then the stream stays failed.
                let error = stream.read(&mut buf).await.unwrap_err();
                let (kind, message) = if forged {
                    (io::ErrorKind::InvalidData, "AEAD authentication failed")
                } else {
                    (io::ErrorKind::UnexpectedEof, "unexpected end of file")
                };
                assert_eq!(error.kind(), kind, "room {room}");
                assert_eq!(error.to_string(), message, "room {room}");
                let mut lone = response(&method, &[&second]);
                if forged {
                    *lone.last_mut().unwrap() ^= 1;
                } else {
                    lone.pop();
                }
                let mut alone = buffered(&lone).await;
                let error = alone.read(&mut buf).await.unwrap_err();
                assert_eq!((error.kind(), error.to_string()), (kind, message.into()));
                let after = stream.read(&mut buf).await.unwrap_err();
                assert_eq!(after.to_string(), "Shadowsocks AEAD stream failed");
            }
        }
    }

    /// A carrier that hands out a script, then ends or fails, and counts the
    /// reads it gets after that.
    struct Script {
        data: Vec<u8>,
        pos: usize,
        failure: Option<io::ErrorKind>,
        ended: bool,
        reads_after_end: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl AsyncRead for Script {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos < self.data.len() {
                let n = out.remaining().min(self.data.len() - self.pos);
                let pos = self.pos;
                out.put_slice(&self.data[pos..pos + n]);
                self.pos += n;
                return Poll::Ready(Ok(()));
            }
            if self.ended {
                self.reads_after_end
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            self.ended = true;
            Poll::Ready(match self.failure {
                Some(kind) => Err(io::Error::new(kind, "carrier reset")),
                None => Ok(()),
            })
        }
    }
    impl AsyncWrite for Script {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            b: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Reads one large record and three small ones through the frame path
    /// (small rooms), which leaves two whole small records read ahead in the
    /// record buffer; the carrier has nothing more.
    async fn whole_records_held(
        failure: Option<io::ErrorKind>,
    ) -> (ClientStream<Script>, Arc<std::sync::atomic::AtomicUsize>) {
        let case = &fixtures()[0];
        let method = method(case);
        let small: Vec<Vec<u8>> = (2..7u8).map(|i| vec![i; 100]).collect();
        let large = vec![1; 8000];
        let mut records: Vec<&[u8]> = vec![&large];
        records.extend(small.iter().map(Vec::as_slice));
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let carrier = Script {
            data: response(&method, &records),
            pos: 0,
            failure,
            ended: false,
            reads_after_end: counter.clone(),
        };
        let salt = vec![4; method.cipher.key_len()];
        let mut stream = ClientStream::with_salt(carrier, method, &target(), &salt).unwrap();
        let mut buf = vec![0; 8000];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 8000);
        let mut buf = vec![0; 300];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 300);
        assert!(stream.body.unread_len() >= 2 * (2 + 2 * TAG_LENGTH + 100));
        (stream, counter)
    }

    #[tokio::test]
    async fn records_read_ahead_are_delivered_before_a_carrier_error() {
        let (mut stream, _) = whole_records_held(Some(io::ErrorKind::ConnectionReset)).await;
        let mut buf = vec![0; 1 << 17];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 200);
        assert!(buf[..100].iter().all(|&b| b == 5) && buf[100..200].iter().all(|&b| b == 6));
        let error = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(error.to_string(), "carrier reset");
        let after = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(after.to_string(), "Shadowsocks AEAD stream failed");
    }

    #[tokio::test]
    async fn an_end_at_a_record_boundary_is_not_read_again() {
        let (mut stream, reads_after_end) = whole_records_held(None).await;
        let mut buf = vec![0; 1 << 17];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 200);
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        assert_eq!(reads_after_end.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
