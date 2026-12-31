//! How much an HTTP/2 connection writes to its carrier at once.

use crate::MemoryClass;

/// The most full DATA frames one write takes
/// ([`gather_data_frames`](h2::client::Builder::gather_data_frames)): what a
/// relay reads at once, 128 KiB or 32 KiB on a phone, in frames of 16 KiB,
/// with the short one that its end leaves.
pub(super) const fn data_frames_a_write(class: MemoryClass) -> usize {
    match class {
        MemoryClass::Standard => 9,
        MemoryClass::Constrained => 3,
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{ready, Context, Poll};

    use http::{Method, Request, Version};
    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
    use tokio::task::JoinHandle;

    use crate::stream::grpc::test_only::open_grpc_h2_stream;
    use crate::stream::{connect_h2, GrpcConfig};
    use crate::{BoxedTransportStream, TransportStream};

    /// One end of a pipe that keeps the length of each write it took.
    struct Carrier {
        io: DuplexStream,
        writes: Arc<Mutex<Vec<usize>>>,
    }

    impl AsyncRead for Carrier {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, output)
        }
    }

    impl AsyncWrite for Carrier {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            let written = ready!(Pin::new(&mut self.io).poll_write(cx, input))?;
            self.writes.lock().unwrap().push(written);
            Poll::Ready(Ok(written))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    impl TransportStream for Carrier {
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

    /// A carrier that has room for everything a test writes, and a peer that
    /// answers with how many bytes one request brought it.
    fn carrier() -> (
        BoxedTransportStream,
        Arc<Mutex<Vec<usize>>>,
        JoinHandle<usize>,
    ) {
        let (io, peer) = tokio::io::duplex(8 << 20);
        let writes = Arc::new(Mutex::new(Vec::new()));
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .initial_window_size(8 << 20)
                .initial_connection_window_size(8 << 20)
                .handshake::<_, bytes::Bytes>(peer)
                .await
                .unwrap();
            let (request, _respond) = connection.accept().await.unwrap().unwrap();
            let mut body = request.into_body();
            let mut arrived = 0;
            tokio::select! {
                () = async {
                    while let Some(frame) = body.data().await {
                        arrived += frame.unwrap().len();
                    }
                } => {}
                _ = poll_fn(|cx| connection.poll_closed(cx)) => panic!("the connection ended first"),
            }
            arrived
        });
        let carrier = Carrier {
            io,
            writes: Arc::clone(&writes),
        };
        (Box::new(carrier), writes, peer)
    }

    /// Uploads as a relay on a desktop does, 128 KiB and a flush at a time.
    async fn upload(line: &mut (impl AsyncWrite + Unpin)) {
        let piece = vec![7u8; 128 * 1024];
        for _ in 0..32 {
            line.write_all(&piece).await.unwrap();
            line.flush().await.unwrap();
            tokio::task::yield_now().await;
        }
        line.shutdown().await.unwrap();
    }

    fn largest(writes: &Mutex<Vec<usize>>) -> usize {
        writes.lock().unwrap().iter().copied().max().unwrap()
    }

    #[tokio::test]
    async fn an_upload_over_grpc_writes_what_the_relay_read_at_once() {
        let (carrier, writes, peer) = carrier();
        let config = GrpcConfig {
            service_name: "test".to_owned(),
            multi_mode: false,
            authority: "example.com".parse().unwrap(),
            user_agent: http::HeaderValue::from_static("test"),
            idle_timeout_secs: 0,
            health_check_timeout_secs: 0,
            permit_without_stream: false,
            initial_windows_size: 0,
        };
        let mut line = open_grpc_h2_stream(carrier, &config).await.unwrap();
        upload(&mut line).await;
        // Eight whole messages and the short ninth, each with its heads.
        assert_eq!(peer.await.unwrap(), 32 * (128 * 1024 + 9 * 8));
        assert_eq!(largest(&writes), 128 * 1024 + 9 * (8 + 9));
    }

    #[tokio::test]
    async fn an_upload_over_xhttp_writes_what_the_relay_read_at_once() {
        let (carrier, writes, peer) = carrier();
        let client = connect_h2(carrier).await.unwrap();
        let request = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::POST)
            .uri("https://example.com/upload")
            .body(())
            .unwrap();
        let (mut line, _response) = client.start_streaming(request).await.unwrap();
        upload(&mut line).await;
        assert_eq!(peer.await.unwrap(), 32 * 128 * 1024);
        assert_eq!(largest(&writes), 128 * 1024 + 8 * 9);
    }
}
