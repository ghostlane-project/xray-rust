//! Adapter for protocol streams which never expose a Vision direct path.
use super::*;
use xray_proxy::SealInPlace;
pub(super) struct ProtocolStream<S> {
    stream: S,
    /// [`TransportStream::has_own_socket`] of what the stream runs over.
    own_socket: bool,
}
impl<S> ProtocolStream<S> {
    pub(super) fn new(stream: S, own_socket: bool) -> Self {
        Self { stream, own_socket }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for ProtocolStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, out)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for ProtocolStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, input)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}
impl<S: AsyncRead + SealInPlace + Unpin + Send> TransportStream for ProtocolStream<S> {
    fn has_own_socket(&self) -> bool {
        self.own_socket
    }
    fn poll_write_in_place(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
        len: usize,
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_in_place(cx, buffer, len)
    }
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read(cx, out)
    }
    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write(cx, input)
    }
}
