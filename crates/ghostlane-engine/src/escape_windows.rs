//! The way out on Windows: a socket leaves by the interface the session
//! names (`IP_UNICAST_IF` for an IPv4 socket, `IPV6_UNICAST_IF` for an IPv6
//! one, set by the interface's index).
//!
//! The index is read once, when the way out opens, so an interface that is
//! not there is refused at the start. The interface is named by its alias as
//! the adapter list shows it (`Ethernet`); a number names an index.
//! Loopback sockets never get here (`escape.rs` leaves them out). The
//! session's `bind` holds the interface alone on Windows.

use std::io;
use std::sync::Arc;

use xray_transport::windows_interface;

use crate::escape::{Binder, RawSocket};
use crate::events::{Events, FailureCode};
use crate::session::Bind;
use crate::Failure;

/// The binding of sockets to `bind.interface`. `events` is for a way out
/// that moves later: each move is printed as `bound`.
///
/// # Errors
/// `bind` when the interface cannot be used.
pub fn open(bind: &Bind, events: &Events) -> Result<Arc<dyn Binder>, Failure> {
    let _ = events;
    let refused = |message: String| Failure::new(FailureCode::Bind, message);
    if let Some(field) = bind.more.keys().next() {
        return Err(refused(format!("`bind.{field}` is not read on Windows")));
    }
    let interface = &bind.interface;
    if interface.is_empty() {
        return Err(refused(format!("`{interface}` is not an interface name")));
    }
    let index = windows_interface::interface_index(interface)
        .map_err(|error| refused(format!("interface `{interface}`: {error}")))?;
    Ok(Arc::new(IndexBinder {
        interface: interface.clone(),
        index,
    }))
}

struct IndexBinder {
    interface: String,
    index: u32,
}

impl Binder for IndexBinder {
    fn bind(&self, socket: RawSocket) -> io::Result<()> {
        windows_interface::set_unicast_if(socket, self.index).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("binding to `{}`: {error}", self.interface),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
    use std::os::windows::io::AsRawSocket;

    use serde_json::{json, Map};

    use super::*;
    use crate::escape::{Escape, TAKEN_OVER};
    use crate::moves::{address_towards, leaving_from};

    fn bind_of(interface: &str) -> Bind {
        Bind {
            interface: interface.to_owned(),
            more: Map::new(),
        }
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn ConvertInterfaceIndexToLuid(index: u32, luid: *mut u64) -> u32;
        fn ConvertInterfaceLuidToAlias(luid: *const u64, alias: *mut u16, length: usize) -> u32;
    }

    /// The first interface the system lists, by alias and index, found by
    /// asking for each index in turn.
    fn an_interface() -> (String, u32) {
        for index in 1..=2000_u32 {
            let mut luid = 0_u64;
            // SAFETY: `luid` is valid for a write of a NET_LUID.
            if unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } != 0 {
                continue;
            }
            let mut alias = [0_u16; 257];
            // SAFETY: `alias` holds the 257 units the call is told.
            if unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) } != 0 {
                continue;
            }
            let end = alias.iter().position(|&unit| unit == 0).unwrap_or(0);
            return (String::from_utf16_lossy(&alias[..end]), index);
        }
        panic!("the system lists no interface");
    }

    #[test]
    fn a_socket_leaves_by_ip_unicast_if() {
        let (name, index) = an_interface();
        let binder = open(&bind_of(&name), &Events::to(Box::new(std::io::sink())))
            .expect("the way out opens");
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let raw = i64::try_from(socket.as_raw_socket()).unwrap();
        // The option is not set before the binder runs.
        assert_eq!(windows_interface::unicast_if_of(raw, false).unwrap(), 0);
        binder.bind(raw).expect("the binder sets the option");
        assert_eq!(
            windows_interface::unicast_if_of(raw, false).unwrap(),
            index,
            "IP_UNICAST_IF holds the index of `{name}`"
        );
    }

    #[test]
    fn an_ipv6_socket_takes_ipv6_unicast_if() {
        let (name, index) = an_interface();
        let binder = open(&bind_of(&name), &Events::to(Box::new(std::io::sink())))
            .expect("the way out opens");
        let Ok(socket) = UdpSocket::bind("[::]:0") else {
            return; // no IPv6 on this host
        };
        let raw = i64::try_from(socket.as_raw_socket()).unwrap();
        binder.bind(raw).expect("the binder sets the option");
        assert_eq!(windows_interface::unicast_if_of(raw, true).unwrap(), index);
    }

    #[test]
    fn a_tcp_socket_is_bound_too() {
        let (name, index) = an_interface();
        let binder = open(&bind_of(&name), &Events::to(Box::new(std::io::sink())))
            .expect("the way out opens");
        let socket = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let raw = i64::try_from(socket.as_raw_socket()).unwrap();
        binder.bind(raw).unwrap();
        assert_eq!(windows_interface::unicast_if_of(raw, false).unwrap(), index);
    }

    /// What `moves.rs` asks: by the interface of the default route, a socket
    /// would leave from the address an unbound one is given.
    #[test]
    fn a_bound_socket_is_given_its_interfaces_address() {
        let address = leaving_from(None);
        assert!(address.is_some(), "the machine has a network");
        let by_interface = |index: u32| {
            let name = index.to_string();
            let binder = open(&bind_of(&name), &Events::to(Box::new(std::io::sink()))).ok()?;
            leaving_from(Some(&Escape::with_binder(name, binder)))
        };
        assert!(
            (1..=2000).any(|index| by_interface(index) == address),
            "no interface gives a socket bound to it {address:?}"
        );
    }

    /// What a program that takes connections over does to one, done by hand:
    /// the socket is bound to the way out and sent back to this machine. The
    /// system's refusal of it is known for that and the dial may be made once
    /// more; the same refusal of a peer there is no way to stands.
    #[tokio::test]
    async fn a_connection_turned_back_to_this_machine_is_known() {
        let address = leaving_from(None);
        assert!(address.is_some(), "the machine has a network");
        let (escape, binder) = (1..=2000_u32)
            .find_map(|index| {
                let name = index.to_string();
                let binder = open(&bind_of(&name), &Events::to(Box::new(std::io::sink()))).ok()?;
                let escape = Escape::with_binder(name, binder.clone());
                (leaving_from(Some(&escape)) == address).then_some((escape, binder))
            })
            .expect("one interface is the way out");

        let here = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        binder
            .bind(i64::try_from(socket.as_raw_socket()).unwrap())
            .unwrap();
        let turned_back = socket
            .connect(here.local_addr().unwrap())
            .await
            .expect_err("a bound socket does not reach loopback");
        let code = turned_back.raw_os_error();

        let far = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
        escape
            .refused(far, turned_back)
            .unwrap_or_else(|said| panic!("{said} ({code:?})"));

        let mut nowhere = vec![SocketAddr::from((Ipv4Addr::UNSPECIFIED, 443))];
        let far = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
        if address_towards(far.ip(), None).is_err() {
            nowhere.push(far);
        }
        for peer in nowhere {
            let refusal = std::io::Error::from_raw_os_error(code.unwrap());
            let said = escape.refused(peer, refusal).expect_err("there is no way");
            assert_eq!(said.raw_os_error(), code, "{peer}: {said}");
        }
    }

    #[test]
    fn an_interface_that_is_not_there_is_refused_at_the_start() {
        let Err(failure) = open(
            &bind_of("no-such-interface-x"),
            &Events::to(Box::new(std::io::sink())),
        ) else {
            panic!("a missing interface must be refused");
        };
        assert!(failure.message.contains("no-such-interface-x"));
    }

    #[test]
    fn a_field_this_system_does_not_read_is_refused() {
        let more = json!({"table": 5}).as_object().unwrap().clone();
        let bind = Bind {
            interface: "Ethernet".to_owned(),
            more,
        };
        assert!(open(&bind, &Events::to(Box::new(std::io::sink()))).is_err());
    }
}
