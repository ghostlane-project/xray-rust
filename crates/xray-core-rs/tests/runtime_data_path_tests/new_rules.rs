//! New routing rules while connections are open: which of them end, and which
//! way the next ones go.

use serde_json::{json, Value};

use super::*;

/// A port that says `name` to whoever connects, and then repeats what comes.
async fn says(name: &'static [u8; 4]) -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = write.write_all(name).await;
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    port
}

/// What `rules` do not take goes by `line`, and `past` is the way past it.
/// Each of the two ends at a port of this machine.
fn ruled([line, past]: [u16; 2], rules: &[&Value]) -> CoreConfig {
    let to = |tag: &str, port: u16| {
        let redirect = format!("127.0.0.1:{port}");
        json!({"tag": tag, "protocol": "freedom", "settings": {"redirect": redirect}})
    };
    let document = json!({
        "inbounds": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": 0}],
        "outbounds": [to("line", line), to("past", past)],
        "dns": {"hosts": {
            "site.test": "203.0.113.7",
            "other.test": "203.0.113.8",
            "home.test": "192.168.0.7",
        }},
        "routing": {"domainStrategy": "IPOnDemand", "rules": rules},
    });
    parse_xray_json(&document.to_string()).unwrap().config
}

/// Connects to `name`, and by which way.
async fn connect(core: &Core, name: &str) -> (TcpStream, [u8; 4]) {
    let proxy = core.inbound_addr(Some("in")).unwrap();
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    socks5_connect_domain(&mut stream, name, 443).await;
    let mut way = [0; 4];
    stream.read_exact(&mut way).await.unwrap();
    (stream, way)
}

/// A person had a site go past the line by its name, and takes that back. Its
/// open connection ends with it, although some addresses still go past the
/// line, and nobody knows whether the site's is one of them. What went there
/// by its address stays, and so does the rest.
#[tokio::test]
async fn a_site_that_is_taken_back_leaves_its_old_way() {
    timeout(Duration::from_secs(10), async {
        let ways = [says(b"line").await, says(b"past").await];
        let site = json!({"domain": ["full:site.test"], "outboundTag": "past"});
        let more = json!({"domain": ["full:more.test"], "outboundTag": "past"});
        let home = json!({"ip": ["192.168.0.0/16"], "outboundTag": "past"});
        let mut core = Core::new(ruled(ways, &[&site, &home])).unwrap();
        core.start().await.unwrap();
        let hold = |rules: &[&Value]| {
            let routing = ruled(ways, rules).routing;
            core.replace_routing_policy(routing).unwrap();
            core.close_rerouted_connections()
        };
        let (mut by_name, way) = connect(&core, "site.test").await;
        assert_eq!(way, *b"past");
        let (mut by_address, way) = connect(&core, "home.test").await;
        assert_eq!(way, *b"past");
        let (mut by_line, way) = connect(&core, "other.test").await;
        assert_eq!(way, *b"line");

        assert_eq!(hold(&[&more, &site, &home]), 0, "nothing to do with them");
        for stream in [&mut by_name, &mut by_address, &mut by_line] {
            assert_echoes(stream, b"first").await;
        }
        assert_eq!(hold(&[&more, &home]), 1, "the site is taken back");
        assert_eq!(by_name.read(&mut [0; 1]).await.unwrap_or(0), 0);
        for stream in [&mut by_address, &mut by_line] {
            assert_echoes(stream, b"second").await;
        }
        assert_eq!(connect(&core, "site.test").await.1, *b"line");
        assert_eq!(hold(&[&more]), 1, "and the addresses");
        assert_eq!(by_address.read(&mut [0; 1]).await.unwrap_or(0), 0);
        assert_echoes(&mut by_line, b"third").await;
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}
