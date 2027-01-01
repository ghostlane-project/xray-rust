mod aead;
mod erase;
mod record_batch;
mod record_buffer;
mod write_batch;

pub mod go_url;

pub mod anytls;

pub mod hysteria;
pub mod inbound;
pub mod mux;
pub mod outbound;
pub mod reverse;
pub mod shadowsocks;
pub mod shadowsocks2022;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;
pub mod wireguard;

pub use write_batch::SealInPlace;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
