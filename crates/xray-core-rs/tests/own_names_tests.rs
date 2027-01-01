//! `dns.dialTag`: the names the core dials itself are asked straight out of
//! the device, of the servers of one DNS outbound. `dns.servers` are then
//! asked only by the rules that route by an address, and may be reached
//! through an outbound whose server has a name.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use xray_core_rs::Core;

const WAIT: Duration = Duration::from_secs(5);
/// An address the rules send through the line, in TEST-NET-3.
const FAR: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

/// A DNS server that knows a few names and remembers the ones it was asked.
struct Names {
    addr: SocketAddr,
    asked: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Names {
    async fn spawn(known: &'static [(&'static str, Ipv4Addr)]) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let heard = Arc::clone(&asked);
        let task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = &buffer[..len];
                let (name, qtype, end) = question(query);
                let address = known.iter().find(|(known, _)| *known == name);
                let mut answer = query[..end].to_vec();
                let found = address.is_some_and(|_| qtype == 1);
                // Recursion is available; a name nobody knows is NXDOMAIN.
                answer[2] = 0x81;
                answer[3] = if address.is_some() { 0x80 } else { 0x83 };
                answer[6..12].copy_from_slice(&[0, u8::from(found), 0, 0, 0, 0]);
                if let (Some((_, address)), true) = (address, found) {
                    answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    answer.extend(address.octets());
                }
                if qtype == 1 {
                    heard.lock().unwrap().push(name);
                }
                let _ = socket.send_to(&answer, from).await;
            }
        });
        Self { addr, asked, task }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Drop for Names {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The name and type a query asks for, and where its question ends.
fn question(query: &[u8]) -> (String, u16, usize) {
    let (mut at, mut name) = (12, String::new());
    while query[at] != 0 {
        let len = usize::from(query[at]);
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(&query[at + 1..at + 1 + len]).unwrap());
        at += 1 + len;
    }
    let qtype = u16::from_be_bytes([query[at + 1], query[at + 2]]);
    (name.to_ascii_lowercase(), qtype, at + 5)
}

/// A server that sends every byte back, and if it is a SOCKS5 proxy first
/// says yes to whatever it is asked for and remembers it.
struct Echo {
    addr: SocketAddr,
    asked: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Echo {
    async fn spawn(proxy: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let heard = Arc::clone(&asked);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let heard = Arc::clone(&heard);
                tokio::spawn(async move {
                    if proxy {
                        let target = accept_socks(&mut stream).await;
                        heard.lock().unwrap().push(target);
                    }
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        Self { addr, asked, task }
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn accept_socks(stream: &mut TcpStream) -> String {
    let mut head = [0_u8; 2];
    stream.read_exact(&mut head).await.unwrap();
    let mut methods = vec![0_u8; usize::from(head[1])];
    stream.read_exact(&mut methods).await.unwrap();
    stream.write_all(&[5, 0]).await.unwrap();
    let mut request = [0_u8; 4];
    stream.read_exact(&mut request).await.unwrap();
    let host = match request[3] {
        1 => {
            let mut address = [0_u8; 4];
            stream.read_exact(&mut address).await.unwrap();
            Ipv4Addr::from(address).to_string()
        }
        3 => {
            let len = usize::from(stream.read_u8().await.unwrap());
            let mut name = vec![0_u8; len];
            stream.read_exact(&mut name).await.unwrap();
            String::from_utf8(name).unwrap()
        }
        kind => panic!("address type {kind}"),
    };
    let port = stream.read_u16().await.unwrap();
    stream
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    format!("{host}:{port}")
}

/// Whether a flow to `name` opens through the SOCKS inbound and carries bytes.
async fn carries(socks: SocketAddr, name: &str, port: u16) -> bool {
    let flow = async {
        let mut stream = TcpStream::connect(socks).await.ok()?;
        stream.write_all(&[5, 1, 0]).await.ok()?;
        let mut method = [0_u8; 2];
        stream.read_exact(&mut method).await.ok()?;
        let mut request = vec![5, 1, 0, 3, u8::try_from(name.len()).unwrap()];
        request.extend(name.as_bytes());
        request.extend(port.to_be_bytes());
        stream.write_all(&request).await.ok()?;
        let mut reply = [0_u8; 10];
        stream.read_exact(&mut reply).await.ok()?;
        if reply[1] != 0 {
            return None;
        }
        stream.write_all(b"ping").await.ok()?;
        let mut back = [0_u8; 4];
        stream.read_exact(&mut back).await.ok()?;
        (&back == b"ping").then_some(())
    };
    timeout(WAIT, flow).await.ok().flatten().is_some()
}

struct Session {
    core: Core,
    socks: SocketAddr,
    /// The device's own resolver.
    own: Names,
    /// The resolver of the rules.
    rules: Names,
    site: Echo,
    line: Echo,
}

const OWN: &[(&str, Ipv4Addr)] = &[
    ("site.test", Ipv4Addr::LOCALHOST),
    ("line.test", Ipv4Addr::LOCALHOST),
];
const RULES: &[(&str, Ipv4Addr)] = &[("site.test", Ipv4Addr::LOCALHOST), ("far.test", FAR)];

/// One rule by address, which sends [`FAR`] through a line whose server has
/// a name, and everything else straight out. The rules' resolver is reached
/// through `rules_by`.
async fn session(rules_by: &str, edit: impl FnOnce(&mut Value)) -> Session {
    let own = Names::spawn(OWN).await;
    let rules = Names::spawn(RULES).await;
    let site = Echo::spawn(false).await;
    let line = Echo::spawn(true).await;
    let mut config = json!({
        "dns": {
            "queryStrategy": "UseIPv4",
            "servers": [{"address": "127.0.0.1", "port": rules.addr.port(), "tag": "rules"}],
            "dialTag": "names"
        },
        "inbounds": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": 0}],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "line", "protocol": "socks", "settings": {
                "servers": [{"address": "line.test", "port": line.addr.port()}]
            }},
            {"tag": "names", "protocol": "dns", "settings": {
                "rewriteAddress": "127.0.0.1", "rewritePort": own.addr.port()
            }}
        ],
        "routing": {"domainStrategy": "IPOnDemand", "rules": [
            {"inboundTag": ["rules"], "outboundTag": rules_by},
            {"ip": ["203.0.113.0/24"], "outboundTag": "line"}
        ]}
    });
    edit(&mut config);
    let parsed = xray_config::parse_xray_json(&config.to_string()).expect("the config parses");
    let mut core = Core::new(parsed.config).expect("core built");
    core.start().await.expect("core started");
    let socks = core.inbound_addr(Some("in")).expect("the SOCKS inbound");
    Session {
        core,
        socks,
        own,
        rules,
        site,
        line,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_asks_one_resolver_and_the_dial_another() {
    let mut session = session("direct", |_| ()).await;

    // By its address the site goes straight out, where its name is asked of
    // the device's own resolver.
    assert!(carries(session.socks, "site.test", session.site.addr.port()).await);
    assert_eq!(session.rules.asked(), ["site.test"]);
    assert_eq!(session.own.asked(), ["site.test"]);

    // By its address this one goes through the line. Its name travels there;
    // only the line's server is looked up, by the device's own resolver.
    assert!(carries(session.socks, "far.test", 443).await);
    assert_eq!(session.rules.asked(), ["site.test", "far.test"]);
    assert_eq!(session.own.asked(), ["site.test", "line.test"]);
    assert_eq!(*session.line.asked.lock().unwrap(), ["far.test:443"]);

    session.core.stop().await.unwrap();
}

/// The questions of the rules go through the line itself: its server's name
/// does not wait for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rules_may_ask_through_a_line_with_a_named_server() {
    let mut session = session("line", |config| {
        // The line's proxy echoes what it is sent, so that a question over
        // TCP comes back as its own answer: a lookup that finds nothing.
        let server = &mut config["dns"]["servers"][0];
        let port = server["port"].as_u64().unwrap();
        *server = json!({"address": format!("tcp://127.0.0.1:{port}"), "tag": "rules"});
    })
    .await;

    assert!(carries(session.socks, "site.test", session.site.addr.port()).await);
    assert!(session.rules.asked().is_empty(), "asked past the line");
    assert_eq!(session.own.asked(), ["line.test", "site.test"]);
    assert_eq!(
        *session.line.asked.lock().unwrap(),
        [format!("127.0.0.1:{}", session.rules.addr.port())]
    );

    session.core.stop().await.unwrap();
}

/// Without the field one resolver serves the rules and the dials, as in
/// every session before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_it_the_servers_answer_the_dials_too() {
    let mut session = session("direct", |config| {
        config["dns"].as_object_mut().unwrap().remove("dialTag");
    })
    .await;

    assert!(carries(session.socks, "site.test", session.site.addr.port()).await);
    assert_eq!(session.rules.asked(), ["site.test"]);
    assert!(session.own.asked().is_empty());

    session.core.stop().await.unwrap();
}

/// `dns.hosts` stand before the device's resolver for these names as well,
/// and a name it does not know is not asked of the host's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosts_come_first_and_the_host_is_never_asked() {
    let mut session = session("direct", |config| {
        config["dns"]["hosts"] = json!({"pinned.test": "127.0.0.1"});
    })
    .await;

    let port = session.site.addr.port();
    assert!(carries(session.socks, "pinned.test", port).await);
    assert!(session.own.asked().is_empty());

    // The host knows this name; neither resolver here does.
    assert!(!carries(session.socks, "localhost", port).await);
    assert_eq!(session.own.asked(), ["localhost"]);

    session.core.stop().await.unwrap();
}
