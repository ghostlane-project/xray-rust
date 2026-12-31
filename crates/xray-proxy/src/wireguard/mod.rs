//! Configuration/cryptokey-routing primitives, not a WireGuard crypto engine.
//! Runtime integration must authenticate/decrypt before source-peer validation.
mod amnezia;
mod keys;
mod peers;

pub use amnezia::{
    Amnezia, AmneziaError, AmneziaFields, AmneziaTimers, HeaderRange, MessageKind, Signature,
    HEADER_NONCE, MAX_DATAGRAM, MAX_JUNK_PACKETS, MAX_PADDING,
};
pub use keys::{KeyError, KeyMaterial};
pub use peers::{AllowedIp, PeerRoutes, RouteError, MAX_ALLOWED_IPS, MAX_PEERS};
