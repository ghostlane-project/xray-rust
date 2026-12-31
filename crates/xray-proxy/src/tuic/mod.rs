//! TUIC version 5 wire primitives, from the protocol's specification.
//!
//! These codecs open no connection and no socket: the client is
//! `xray-transport`'s.

mod reassembly;
mod wire;

pub use reassembly::{
    OwnedAddress, Reassembled, Reassembler, ReassemblyError, ReassemblyLimits, MAX_FRAGMENTS,
};
pub use wire::{
    address_length, authenticate, decode_command, decode_packet, dissociate, fragment_packet,
    packet_header_length, put_address, put_connect, put_packet_header, Address, Command, Packet,
    WireError, AUTHENTICATE_LENGTH, DISSOCIATE_LENGTH, HEARTBEAT, MAX_COMMAND_LENGTH,
    MAX_DOMAIN_LENGTH, MAX_PAYLOAD, VERSION,
};
