//! What a server answers in small pieces comes to the program as it is sent,
//! through the SOCKS and the HTTP inbound.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;
use xray_core_rs::Core;

/// Answers every byte with two pieces, one a little after the other.
async fn server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            stream.set_nodelay(true).unwrap();
            tokio::spawn(async move {
                while stream.read_u8().await.is_ok() {
                    stream.write_all(b"a").await.unwrap();
                    sleep(Duration::from_millis(2)).await;
                    stream.write_all(b"b").await.unwrap();
                }
            });
        }
    });
    address
}

/// A connection to `server` through the inbound at `proxy`.
async fn through(tag: &str, proxy: SocketAddr, server: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    if tag == "socks" {
        stream.write_all(&[5, 1, 0]).await.unwrap();
        stream.read_exact(&mut [0; 2]).await.unwrap();
        let [high, low] = server.port().to_be_bytes();
        let request = [5, 1, 0, 1, 127, 0, 0, 1, high, low];
        stream.write_all(&request).await.unwrap();
        stream.read_exact(&mut [0; 10]).await.unwrap();
    } else {
        let request = format!("CONNECT {server} HTTP/1.1\r\nHost: {server}\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
    }
    stream
}

#[tokio::test]
async fn a_small_piece_does_not_wait_for_the_one_before_to_be_acknowledged() {
    let server = server().await;
    let config = r#"{"inbounds": [
            {"tag": "socks", "protocol": "socks", "listen": "127.0.0.1", "port": 0},
            {"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 0}],
        "outbounds": [{"protocol": "freedom"}]}"#;
    let config = xray_config::parse_xray_json(config).unwrap().config;
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    for tag in ["socks", "http"] {
        let mut stream = through(tag, core.inbound_addr(Some(tag)).unwrap(), server).await;
        let mut took = Vec::new();
        for _ in 0..40 {
            let asked = Instant::now();
            stream.write_all(b"?").await.unwrap();
            stream.read_exact(&mut [0; 2]).await.unwrap();
            took.push(asked.elapsed());
        }
        // Once a system has seen questions and answers it puts its
        // acknowledgments off, by 40 ms at least. However busy this machine
        // is, none of the last ones would be quicker than that.
        let quickest = took[20..].iter().min().unwrap();
        assert!(*quickest < Duration::from_millis(30), "{tag}: {took:?}");
    }
    core.stop().await.unwrap();
}
