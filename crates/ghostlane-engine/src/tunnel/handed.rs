//! An interface that its maker hands over: the `utun` of a Mac, which only
//! root makes, which nobody opens by its name, and which goes with its last
//! descriptor.
//!
//! The maker listens on a Unix socket. The engine connects and writes a line,
//! `{"verb":"take","interface":"utun9"}`, and is answered with a line:
//! `{"ok":true,"mtu":1500}` with the interface's descriptor beside it, or
//! `{"ok":false,"error":"why"}`, with `"state":"idle"` where there is no such
//! interface yet. Both keep the connection for as long as the interface is
//! theirs: the maker closes it to have the interface given up, and the engine
//! has given it up when it closes it.

use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use ghostlane_tunnel::device::{Descriptor, Framing};
use serde::Deserialize;

use super::Taken;

/// How long the maker may take to answer.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long its answer may be.
const LONGEST: usize = 64 * 1024;

/// What an interface that was handed over has in front of each packet.
const FRAMING: Framing = if cfg!(target_vendor = "apple") {
    Framing::Family
} else {
    Framing::None
};

#[derive(Deserialize)]
struct Answer {
    ok: bool,
    #[serde(default)]
    mtu: usize,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
}

/// Asks whoever listens at `socket` for the interface `name`.
pub(super) fn take(socket: &Path, name: &str) -> io::Result<Taken> {
    let connection = UnixStream::connect(socket).map_err(|error| {
        // Not that the interface is not there yet.
        io::Error::other(format!(
            "nobody hands it over at {}: {error}",
            socket.display()
        ))
    })?;
    connection.set_read_timeout(Some(PATIENCE))?;
    connection.set_write_timeout(Some(PATIENCE))?;
    let request = serde_json::json!({ "verb": "take", "interface": name });
    (&connection).write_all(format!("{request}\n").as_bytes())?;
    let (answer, descriptor) = read(&connection)?;
    let answer: Answer = serde_json::from_slice(&answer).map_err(io::Error::other)?;
    if !answer.ok {
        return Err(if answer.state == "idle" {
            io::ErrorKind::NotFound.into()
        } else {
            io::Error::other(answer.error)
        });
    }
    let descriptor = descriptor.ok_or_else(|| io::Error::other("the answer has no descriptor"))?;
    if !(1280..=65535).contains(&answer.mtu) {
        return Err(io::Error::other(format!("an MTU of {}", answer.mtu)));
    }
    connection.set_nonblocking(true)?;
    let connection = tokio::net::UnixStream::from_std(connection)?;
    Ok(Taken {
        device: Box::new(Descriptor::new(descriptor, FRAMING, answer.mtu)?),
        mtu: answer.mtu,
        gone: Box::pin(async move {
            // Nothing more is said over it: it only ends.
            while connection.readable().await.is_ok() {
                match connection.try_read(&mut [0; 64]) {
                    Ok(1..) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Ok(0) | Err(_) => return,
                }
            }
        }),
    })
}

/// Reads one line, and the first descriptor that came with it.
fn read(connection: &UnixStream) -> io::Result<(Vec<u8>, Option<OwnedFd>)> {
    let mut answer = Vec::new();
    let mut handed = None;
    while !answer.ends_with(b"\n") {
        let mut bytes = [0_u8; 4096];
        // Room for one descriptor, where the system wants it to begin.
        let mut control = [0_u64; 4];
        let mut part = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        // SAFETY: a header of zeros is a header with nothing in it.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &raw mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control) as _;
        // SAFETY: the header's two buffers live longer than the call, which
        // writes no further than they are long.
        let read = unsafe { libc::recvmsg(connection.as_raw_fd(), &raw mut message, 0) };
        let Ok(read) = usize::try_from(read) else {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        };
        // SAFETY: the call has filled the header, whose buffer is still there.
        let came = unsafe { descriptors(&message) };
        if message.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::Error::other(
                "more descriptors come with the answer than one",
            ));
        }
        for descriptor in came {
            handed.get_or_insert(descriptor);
        }
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        answer.extend_from_slice(&bytes[..read]);
        if answer.len() > LONGEST {
            return Err(io::Error::other("the answer has no end"));
        }
    }
    Ok((answer, handed))
}

/// The descriptors that came with a message: each is this process's from now
/// on, and closed when nobody keeps it.
///
/// # Safety
/// `message` is what `recvmsg` has filled, asked for once, and its control
/// buffer is still there.
#[allow(clippy::unnecessary_cast)] // Not of one size on every system.
unsafe fn descriptors(message: &libc::msghdr) -> Vec<OwnedFd> {
    let mut came = Vec::new();
    let end = message.msg_control as usize + message.msg_controllen as usize;
    // SAFETY: the system has written whole headers, and the macros stay within
    // the buffer. A header may say that it holds more than there was room for:
    // only what lies before the end is read. A descriptor may stand where no
    // `c_int` may, and is nobody else's yet.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let held = ((*header).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                let first = libc::CMSG_DATA(header).cast::<libc::c_int>();
                let held = held.min(end.saturating_sub(first as usize));
                for index in 0..held / size_of::<libc::c_int>() {
                    let descriptor = first.add(index).read_unaligned();
                    libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC);
                    came.push(OwnedFd::from_raw_fd(descriptor));
                }
            }
            header = libc::CMSG_NXTHDR(message, header);
        }
    }
    came
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Events;
    use crate::tunnel::Served;
    use crate::{session, Ctx};
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::{UnixDatagram, UnixListener};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Said(Arc<Mutex<Vec<u8>>>);

    impl Write for Said {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Said {
        fn lines(&self) -> Vec<String> {
            let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
            text.lines().map(str::to_owned).collect()
        }

        /// Waits until so many events have been said.
        async fn until(&self, count: usize) -> Vec<String> {
            let enough = async {
                while self.lines().len() < count {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let late = tokio::time::timeout(Duration::from_secs(20), enough).await;
            late.unwrap_or_else(|_| panic!("only {:?}", self.lines()));
            self.lines()
        }
    }

    /// Whoever makes the interface: answers each that asks, in turn.
    struct Maker {
        listener: UnixListener,
        path: std::path::PathBuf,
    }

    impl Maker {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Short: a socket's path has little room.
            let name = format!("gle-{}-{number}.sock", std::process::id());
            let path = std::env::temp_dir().join(name);
            let listener = UnixListener::bind(&path).unwrap();
            Self { listener, path }
        }

        /// Answers the next that asks, with the descriptors `beside` the line.
        fn answer(&self, line: &str, beside: &[&dyn AsRawFd]) -> UnixStream {
            let (stream, _) = self.listener.accept().unwrap();
            let mut asked = String::new();
            BufReader::new(&stream).read_line(&mut asked).unwrap();
            let asked: serde_json::Value = serde_json::from_str(&asked).unwrap();
            assert_eq!(
                asked,
                serde_json::json!({"verb": "take", "interface": "utun9"})
            );
            let sent = format!("{line}\n");
            let given: Vec<libc::c_int> = beside.iter().map(|one| one.as_raw_fd()).collect();
            let mut control = [0_u64; 8];
            let mut part = libc::iovec {
                iov_base: sent.as_ptr().cast_mut().cast(),
                iov_len: sent.len(),
            };
            let size = size_of_val(&given[..]) as u32;
            // SAFETY: a header whose buffers live until the call returns, with
            // one control message as long as its header says.
            unsafe {
                let mut message: libc::msghdr = std::mem::zeroed();
                message.msg_iov = &raw mut part;
                message.msg_iovlen = 1;
                if !given.is_empty() {
                    message.msg_control = control.as_mut_ptr().cast();
                    message.msg_controllen = libc::CMSG_SPACE(size) as _;
                    let header = libc::CMSG_FIRSTHDR(&raw const message);
                    (*header).cmsg_level = libc::SOL_SOCKET;
                    (*header).cmsg_type = libc::SCM_RIGHTS;
                    (*header).cmsg_len = libc::CMSG_LEN(size) as _;
                    let data = libc::CMSG_DATA(header).cast::<libc::c_int>();
                    for (index, one) in given.iter().enumerate() {
                        data.add(index).write_unaligned(*one);
                    }
                }
                let wrote = libc::sendmsg(stream.as_raw_fd(), &raw const message, 0);
                assert_eq!(wrote, sent.len() as isize, "{}", io::Error::last_os_error());
            }
            stream
        }
    }

    impl Drop for Maker {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// An echo request, as the system sends one into a tunnel.
    fn ping() -> Vec<u8> {
        let mut packet = vec![
            0x45, 0, 0, 32, 0, 1, 0, 0, 64, 1, 0, 0, 10, 0, 0, 2, 203, 0, 113, 7, // IPv4
            8, 0, 0, 0, 0, 7, 0, 1, b'p', b'i', b'n', b'g', // ICMP
        ];
        for (at, range) in [(10, 0..20), (22, 20..32)] {
            let mut sum = packet[range]
                .chunks(2)
                .map(|two| (u32::from(two[0]) << 8) | u32::from(two[1]))
                .sum::<u32>();
            sum = (sum & 0xffff) + (sum >> 16);
            sum = (sum & 0xffff) + (sum >> 16);
            packet[at..at + 2].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        }
        if FRAMING == Framing::Family {
            packet.splice(0..0, (libc::AF_INET as u32).to_be_bytes());
        }
        packet
    }

    #[tokio::test]
    async fn an_interface_is_taken_from_its_maker_and_given_up_when_it_says_so() {
        let maker = Maker::new();
        let said = Said::default();
        let ctx = Ctx {
            events: Events::to(Box::new(said.clone())),
            escape: None,
        };
        let tunnel = session::Tunnel {
            interface: "utun9".to_owned(),
            socket: Some(maker.path.clone()),
        };
        let (tunnels, mut served) = tokio::sync::mpsc::unbounded_channel();
        let following = tokio::spawn({
            let served = Served::new(&tunnel, tunnels, &ctx);
            async move { served.follow().await }
        });
        let making = tokio::task::spawn_blocking(move || {
            maker.answer(
                r#"{"ok":false,"state":"idle","error":"there is no tunnel"}"#,
                &[],
            );
            let (ours, theirs) = UnixDatagram::pair().unwrap();
            let kept = maker.answer(r#"{"ok":true,"mtu":1500}"#, &[&theirs]);
            (maker, ours, kept)
        });
        let (maker, ours, kept) = making.await.unwrap();
        assert_eq!(
            said.until(1).await,
            [r#"{"event":"tunnel","interface":"utun9","taken":true}"#]
        );

        // It is the interface's own descriptor, and served.
        let (tunnel, _arrivals) = served.recv().await.unwrap();
        tokio::spawn(async move { tunnel.run().await });
        ours.send(&ping()).unwrap();
        ours.set_nonblocking(true).unwrap();
        let ours = tokio::net::UnixDatagram::from_std(ours).unwrap();
        let mut answer = [0; 2048];
        let size = tokio::time::timeout(Duration::from_secs(20), ours.recv(&mut answer));
        let size = size.await.expect("an answer").unwrap();
        assert_eq!(&answer[size - 4..size], b"ping");

        drop(kept);
        assert_eq!(
            said.until(2).await[1],
            r#"{"event":"tunnel","interface":"utun9","taken":false}"#
        );
        // Nobody has it any more, and the next is asked for.
        let let_go = async {
            while ours.send(&ping()).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), let_go)
            .await
            .expect("closed");
        let making = tokio::task::spawn_blocking(move || {
            maker.answer(r#"{"ok":false,"error":"another program has it"}"#, &[]);
            let (_ours, theirs) = UnixDatagram::pair().unwrap();
            maker.answer(r#"{"ok":true,"mtu":1500}"#, &[&theirs])
        });
        let _kept = making.await.unwrap();
        assert_eq!(
            said.until(3).await[2],
            r#"{"event":"tunnel","interface":"utun9","taken":true}"#
        );
        following.abort();
    }

    #[tokio::test]
    async fn an_answer_that_is_none_hands_nothing_over() {
        let maker = Maker::new();
        let path = maker.path.clone();
        let (one, other) = UnixDatagram::pair().unwrap();
        let (sent, asked) = std::sync::mpsc::channel::<(String, usize)>();
        let answering = std::thread::spawn(move || {
            let mut given: [&dyn AsRawFd; 12] = [&one; 12];
            given[1] = &other;
            for (line, count) in asked {
                drop(maker.answer(&line, &given[..count]));
            }
        });
        for (line, given, why) in [
            (r#"{"ok":true,"mtu":1500}"#, 0, "no descriptor"),
            (r#"{"ok":true,"mtu":500}"#, 1, "an MTU of 500"),
            (r#"{"ok":true}"#, 1, "an MTU of 0"),
            (
                r#"{"ok":false,"error":"another program has it"}"#,
                0,
                "another program has it",
            ),
            (r#"{"mtu":1500}"#, 1, "missing field `ok`"),
            // More than there is room for.
            (r#"{"ok":true,"mtu":1500}"#, 12, "more descriptors"),
            ("nothing", 0, "expected"),
        ] {
            sent.send((line.to_owned(), given)).unwrap();
            let path = path.clone();
            let taken = tokio::task::spawn_blocking(move || take(&path, "utun9"))
                .await
                .unwrap();
            let refused = taken.err().expect(line).to_string();
            assert!(refused.contains(why), "{refused}");
        }
        // Of two descriptors the second is closed.
        sent.send((r#"{"ok":true,"mtu":1500}"#.to_owned(), 2))
            .unwrap();
        let asked = path.clone();
        let taken = tokio::task::spawn_blocking(move || take(&asked, "utun9"))
            .await
            .unwrap();
        assert_eq!(taken.unwrap().mtu, 1500);
        drop(sent);
        answering.join().unwrap();

        let nobody = tokio::task::spawn_blocking(move || take(&path, "utun9"))
            .await
            .unwrap();
        let why = nobody.err().unwrap();
        assert!(
            why.kind() != io::ErrorKind::NotFound && why.to_string().contains("nobody"),
            "{why}"
        );
    }
}
