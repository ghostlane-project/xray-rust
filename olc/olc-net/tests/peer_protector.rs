// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The protector that is told the peer: a TCP dial names the address it
//! dials, a dial the system refused ends with the protector's word, and a
//! protector of the old form is handed the same sockets as before. The
//! protector is process-wide, so this is one test in a process of its own.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex};

use olc_net::net::{dial_tcp, set_peer_protector, set_protector, udp_socket, PeerProtector};

const REFUSED: &str = "protect: socket protector rejected the socket";

/// Allows every socket or none, and writes down the peers it is told.
struct Told {
    allows: bool,
    peers: Arc<Mutex<Vec<Option<SocketAddr>>>>,
}

impl PeerProtector for Told {
    fn allows(&self, _: RawFd, peer: Option<SocketAddr>) -> bool {
        self.peers.lock().unwrap().push(peer);
        self.allows
    }

    fn refused(&self, peer: SocketAddr, error: io::Error) -> io::Error {
        io::Error::new(error.kind(), format!("held on the way to {peer}"))
    }
}

#[tokio::test]
async fn a_dial_tells_the_protector_its_address_and_the_old_form_keeps_working() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();

    let peers: Arc<Mutex<Vec<Option<SocketAddr>>>> = Arc::default();
    set_peer_protector(Some(Arc::new(Told {
        allows: true,
        peers: Arc::clone(&peers),
    })));
    dial_tcp(addr).await.unwrap();
    udp_socket(Ipv4Addr::UNSPECIFIED.into()).await.unwrap();
    assert_eq!(
        *peers.lock().unwrap(),
        [Some(addr), None],
        "a TCP dial names its address; a UDP socket has no peer yet"
    );

    // Nobody listens there: the listener is gone once its address is read.
    let nobody = {
        let gone = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gone.local_addr().unwrap()
    };
    let refused = dial_tcp(nobody).await.unwrap_err();
    assert_eq!(refused.to_string(), format!("held on the way to {nobody}"));
    assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);

    set_peer_protector(Some(Arc::new(Told {
        allows: false,
        peers,
    })));
    let refused = dial_tcp(addr).await.unwrap_err();
    assert_eq!(refused.to_string(), REFUSED);

    // The old form, as olc-ffi installs it: each socket, once, as before.
    let sockets: Arc<Mutex<Vec<RawFd>>> = Arc::default();
    let record = Arc::clone(&sockets);
    set_protector(Some(Arc::new(move |fd| {
        record.lock().unwrap().push(fd);
        true
    })));
    let stream = dial_tcp(addr).await.unwrap();
    let socket = udp_socket(Ipv4Addr::UNSPECIFIED.into()).await.unwrap();
    {
        use std::os::fd::AsRawFd;
        assert_eq!(
            *sockets.lock().unwrap(),
            [stream.as_raw_fd(), socket.as_raw_fd()]
        );
    }
    let refused = dial_tcp(nobody).await.unwrap_err();
    assert!(refused.raw_os_error().is_some(), "{refused}");
    set_protector(Some(Arc::new(|_| false)));
    let refused = dial_tcp(addr).await.unwrap_err();
    assert_eq!(refused.to_string(), REFUSED);

    set_protector(None);
    dial_tcp(addr).await.unwrap();
}
