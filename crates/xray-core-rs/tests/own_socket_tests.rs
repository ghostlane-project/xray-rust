//! Which outbounds' streams say that what a reader leaves waits in a socket of
//! their own: a download from one of those lets others run more often.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xray_core_rs::{open_tcp_stream_with_resolver_and_dialer, OutboundRouter};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::{SystemDnsResolver, TransportDialer};

const ID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

/// Keeps what it accepts, and answers a request for an upgrade.
async fn server() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut asked = [0; 4096];
                while let Ok(1..) = socket.read(&mut asked).await {
                    if asked.starts_with(b"GET ") {
                        let answer = b"HTTP/1.1 101 Switching Protocols\r\n\
                            Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
                        let _ = socket.write_all(answer).await;
                    }
                }
            });
        }
    });
    address
}

async fn has_own_socket(protocol: &str, settings: Value, stream: Value, mux: bool) -> bool {
    let config = json!({"outbounds": [{
        "protocol": protocol,
        "settings": settings,
        "streamSettings": stream,
        "mux": {"enabled": mux, "concurrency": 8},
    }]});
    let config = xray_config::parse_xray_json(&config.to_string()).unwrap();
    let router = OutboundRouter::new(Arc::new(config.config));
    let outbound = router.select_tcp_outbound().unwrap();
    let target = Target::new(
        TargetAddr::Ip(Ipv4Addr::LOCALHOST.into()),
        443,
        Network::Tcp,
    );
    let dialer = TransportDialer::system().unwrap();
    open_tcp_stream_with_resolver_and_dialer(&outbound, &target, &SystemDnsResolver, &dialer)
        .await
        .unwrap()
        .has_own_socket()
}

#[tokio::test]
async fn a_cipher_over_a_connection_of_its_own_has_its_socket() {
    let at = server().await;
    let (address, port) = (at.ip().to_string(), at.port());
    let vmess = json!({"vnext": [{"address": address, "port": port,
        "users": [{"id": ID, "security": "aes-128-gcm"}]}]});
    let shadowsocks = json!({"servers": [{"address": address, "port": port,
        "method": "aes-256-gcm", "password": "a loopback password"}]});
    let vless = json!({"vnext": [{"address": address, "port": port,
        "users": [{"id": ID, "encryption": "none"}]}]});
    let raw = json!({"network": "raw"});
    let upgrade = json!({"network": "httpupgrade", "httpupgradeSettings": {"path": "/"}});
    for (protocol, settings, stream) in [
        ("vmess", &vmess, &raw),
        ("vmess", &vmess, &upgrade),
        ("shadowsocks", &shadowsocks, &raw),
        ("vless", &vless, &raw),
        ("vless", &vless, &upgrade),
    ] {
        let own = has_own_socket(protocol, settings.clone(), stream.clone(), false).await;
        assert!(own, "{protocol} over {stream}");
    }
    // Several connections in one: whoever reads that holds what one of them leaves.
    assert!(!has_own_socket("vmess", vmess, raw, true).await);
}
