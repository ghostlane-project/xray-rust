//! A `relay` mask that takes its pass from a service, through the process's
//! provider. It has its own test binary: the provider is installed once for
//! the process.
#[path = "support/turn_server.rs"]
mod turn_server;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use turn_server::{Behaviour, TurnServer, PASSWORD, USERNAME};
use xray_transport::relay::{
    connect, set_relay_pass_provider, RelayConfig, RelayEnv, RelayError, RelayPass, RelayPassError,
    RelayPassProvider, RelaySource,
};
use xray_transport::SystemDnsResolver;
use zeroize::Zeroizing;

#[derive(Default)]
struct Provider {
    /// Room to the pass it gives.
    passes: Mutex<HashMap<String, RelayPass>>,
    forgotten: Mutex<Vec<String>>,
}

#[async_trait]
impl RelayPassProvider for Provider {
    async fn pass(
        &self,
        service: &str,
        room: &str,
        _env: &RelayEnv,
    ) -> Result<RelayPass, RelayPassError> {
        assert_eq!(service, "dion");
        self.passes
            .lock()
            .unwrap()
            .get(room)
            .cloned()
            .ok_or(RelayPassError("the room is gone"))
    }

    fn forget(&self, _service: &str, room: &str) {
        self.forgotten.lock().unwrap().push(room.to_owned());
    }
}

fn provider() -> Arc<Provider> {
    static PROVIDER: OnceLock<Arc<Provider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let provider = Arc::new(Provider::default());
            set_relay_pass_provider(provider.clone());
            provider
        })
        .clone()
}

async fn dial(room: &str) -> Result<(), RelayError> {
    let config = RelayConfig {
        source: RelaySource::Service {
            name: "dion".into(),
            room: Zeroizing::new(room.into()),
        },
    };
    let env = RelayEnv {
        resolver: Arc::new(SystemDnsResolver),
        protector: None,
    };
    connect(&config, "127.0.0.1:9".parse().unwrap(), &env)
        .await
        .map(drop)
}

fn pass(server: &TurnServer, password: &str) -> RelayPass {
    RelayPass {
        servers: vec![server.udp_url()],
        username: Zeroizing::new(USERNAME.into()),
        password: Zeroizing::new(password.into()),
    }
}

#[tokio::test]
async fn a_pass_is_used_and_a_refused_one_forgotten() {
    let provider = provider();
    let server = TurnServer::start(Behaviour::default()).await;
    provider.passes.lock().unwrap().extend([
        ("good".to_owned(), pass(&server, PASSWORD)),
        ("stale".to_owned(), pass(&server, "synthetic-old-password")),
    ]);
    dial("good").await.unwrap();
    assert!(provider.forgotten.lock().unwrap().is_empty());
    assert_eq!(dial("stale").await, Err(RelayError::Credentials));
    assert_eq!(*provider.forgotten.lock().unwrap(), ["stale"]);
    let gone = dial("missing").await.unwrap_err();
    assert_eq!(gone.to_string(), "no relay pass: the room is gone");
}
