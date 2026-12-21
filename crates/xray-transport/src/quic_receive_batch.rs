//! A smaller quinn receive buffer for endpoints that carry one connection.
//!
//! Quinn sizes every endpoint's receive buffer for a batch of datagrams: 32 on
//! Linux and Android, where each datagram slot also holds 64 GRO segments of
//! 1,472 bytes. A socket wrapped here asks the vendored quinn for a smaller
//! batch; GRO and everything else pass through unchanged.
use quinn::{udp, AsyncUdpSocket, UdpPoller};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

/// Wraps `inner` so its endpoint reads at most `batch` datagrams per call
/// and sizes its receive buffer for that many.
pub(crate) fn cap(inner: Arc<dyn AsyncUdpSocket>, batch: usize) -> Arc<dyn AsyncUdpSocket> {
    Arc::new(ReceiveBatchCap { inner, batch })
}

#[derive(Debug)]
struct ReceiveBatchCap {
    inner: Arc<dyn AsyncUdpSocket>,
    batch: usize,
}

impl AsyncUdpSocket for ReceiveBatchCap {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn max_receive_batch(&self) -> usize {
        self.batch.min(self.inner.max_receive_batch())
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    /// Records the receive buffers an endpoint offers, as a GRO socket would
    /// see them, and never yields a datagram.
    #[derive(Debug, Default)]
    struct RecordingSocket {
        offered: Mutex<Option<Vec<usize>>>,
    }

    impl AsyncUdpSocket for RecordingSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unreachable!("the endpoint never sends")
        }

        fn try_send(&self, _transmit: &udp::Transmit) -> io::Result<()> {
            unreachable!("the endpoint never sends")
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            assert_eq!(bufs.len(), meta.len());
            *self.offered.lock().unwrap() = Some(bufs.iter().map(|buf| buf.len()).collect());
            Poll::Pending
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 9)))
        }

        fn max_receive_segments(&self) -> usize {
            64
        }
    }

    /// The receive buffers an endpoint on `socket` offers `recorder` first.
    async fn offered_buffers(
        socket: Arc<dyn AsyncUdpSocket>,
        recorder: &RecordingSocket,
    ) -> Vec<usize> {
        let _endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(offered) = recorder.offered.lock().unwrap().take() {
                    return offered;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the endpoint driver polls its socket")
    }

    /// Takes `read_takes` to hand over each batch it has, as a read does
    /// that the endpoint is still inside when the datagrams arrive.
    #[derive(Debug)]
    struct SlowRead {
        inner: Arc<dyn AsyncUdpSocket>,
        read_takes: Duration,
    }

    impl AsyncUdpSocket for SlowRead {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            self.inner.clone().create_io_poller()
        }

        fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
            self.inner.try_send(transmit)
        }

        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let read = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
            std::thread::sleep(self.read_takes);
            Poll::Ready(Ok(read))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.inner.local_addr()
        }

        fn max_transmit_segments(&self) -> usize {
            self.inner.max_transmit_segments()
        }

        fn max_receive_segments(&self) -> usize {
            self.inner.max_receive_segments()
        }

        fn may_fragment(&self) -> bool {
            self.inner.may_fragment()
        }
    }

    /// A server and the client's settings for it, on a certificate of their own.
    fn loopback_configs(server_name: &str) -> (quinn::ServerConfig, quinn::ClientConfig) {
        use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![server_name.to_owned()]).unwrap();
        let certificate = cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (
            quinn::ServerConfig::with_crypto(Arc::new(
                QuicServerConfig::try_from(server_tls).unwrap(),
            )),
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap())),
        )
    }

    #[tokio::test]
    async fn a_datagram_is_dated_when_its_read_returns() {
        // Every read on the client takes this long, so nothing it receives
        // can answer a packet younger than this. A round trip measured
        // shorter dated a datagram before the read that returned it.
        let read_takes = Duration::from_millis(50);
        let (server_config, client_config) = loopback_configs("quic.test");
        let server =
            quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let server_address = server.local_addr().unwrap();
        let serving = tokio::spawn(async move {
            let connection = server.accept().await.unwrap().await.unwrap();
            connection.closed().await;
        });

        let runtime = Arc::new(quinn::TokioRuntime);
        let socket = quinn::Runtime::wrap_udp_socket(
            &*runtime,
            std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap(),
        )
        .unwrap();
        let mut client = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            Arc::new(SlowRead {
                inner: socket,
                read_takes,
            }),
            runtime,
        )
        .unwrap();
        client.set_default_client_config(client_config);
        let connection = tokio::time::timeout(
            Duration::from_secs(20),
            client.connect(server_address, "quic.test").unwrap(),
        )
        .await
        .expect("the handshake completes")
        .unwrap();

        assert!(
            connection.rtt() >= read_takes,
            "the round trip is {:?} and a read alone takes {read_takes:?}",
            connection.rtt()
        );
        connection.close(0u32.into(), b"");
        serving.abort();
    }

    #[tokio::test]
    async fn a_capped_endpoint_offers_only_its_batch_of_gro_slots() {
        let slot = 1_472 * 64;
        let recorder = Arc::new(RecordingSocket::default());
        let offered = offered_buffers(cap(recorder.clone(), 4), &recorder).await;
        assert_eq!(offered, vec![slot; 4.min(udp::BATCH_SIZE)]);

        let recorder = Arc::new(RecordingSocket::default());
        let offered = offered_buffers(recorder.clone(), &recorder).await;
        assert_eq!(
            offered,
            vec![slot; udp::BATCH_SIZE],
            "an uncapped socket keeps quinn's batch"
        );

        let recorder = Arc::new(RecordingSocket::default());
        let offered = offered_buffers(cap(recorder.clone(), 1_000), &recorder).await;
        assert_eq!(
            offered,
            vec![slot; udp::BATCH_SIZE],
            "a cap never raises quinn's batch"
        );
    }
}
