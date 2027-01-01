//! Client side of AnyTLS, protocol version 2, over any stream: TLS or REALITY
//! is the caller's carrier. Written from the protocol document of
//! anytls/anytls-go (`docs/protocol.md`).
//!
//! A session is one carrier. It authenticates, then carries streams one after
//! another; the outbound's [`Client`] keeps the idle ones and pads the first
//! packets of each as the [`PaddingScheme`] says.

mod client;
mod frame;
mod padding;
mod session;

#[cfg(test)]
mod tests;

pub use client::{Carrier, Client, IdlePolicy, Stream, MAX_IDLE_SESSIONS, MAX_PASSWORD_LENGTH};
pub use frame::{
    datagram_request, decode_datagram, push_datagram, stream_target, WireError, MAX_DATAGRAM_FRAME,
    UDP_OVER_TCP_ADDRESS,
};
pub use padding::PaddingScheme;
pub use session::{whole_write, SYNACK_WAIT};
