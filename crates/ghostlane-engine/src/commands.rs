//! What a parent asks of a session while it runs: one JSON object a line on
//! the engine's stdin, each answered by a `reply` event with the same `id`.
//! The answers come as they are ready, not in the order asked.
//!
//! Nothing here ends a session. Stdin that closes does, as before, and a
//! parent that never writes anything loses nothing.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::io::{BufRead, Read};
use std::path::PathBuf;
use std::pin::Pin;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use xray_core_rs::{documents, ConnectionId, Core, OutboundProbeError};

use crate::core_run::{CoreLine, Rules};
use crate::events::{Event, Events};

/// The longest line read as a command, its newline counted.
const LONGEST: usize = 64 * 1024;
/// The answer of a room alone.
const NO_CORE: &str = "the session has no core";

/// What a parent may ask. The `id` beside it is not part of it.
#[derive(Debug, Deserialize)]
#[serde(
    tag = "command",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Command {
    /// The balancers, what they go by and what their members answered.
    Groups {},
    /// Sends the flows of `group` through `member`; without one, as the
    /// group's own strategy has it. The connections it has are closed, so
    /// that the choice holds for all there is.
    Select {
        group: String,
        member: Option<String>,
    },
    /// Asks every member of `group` whether it answers; done when they have.
    Test { group: String },
    /// Ends the tests that run and forgets those that wait.
    StopTests {},
    /// The connections there are, and the last ones that ended.
    Connections {},
    /// Closes one connection.
    Close { connection: u64 },
    /// Closes the connections that went by `group`.
    CloseGroup { group: String },
    /// Has the core go by the rules in `file`, for the connections there are
    /// too: those that they lead another way are closed.
    Rules { file: PathBuf },
}

/// What takes its time, and the `id` of the command it is for.
type Running<'a, T> = (
    u64,
    Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>,
);

/// One line of stdin, or `None` for one that is too long to be a command.
type Line = Option<Vec<u8>>;

/// The lines a parent writes, read elsewhere.
pub struct Commands {
    lines: mpsc::UnboundedReceiver<Line>,
}

/// Where the lines come from.
pub struct Reader {
    lines: mpsc::UnboundedSender<Line>,
}

/// The two ends: the reader for a thread of its own, since reading stdin
/// blocks, and the commands for the session.
#[must_use]
pub fn channel() -> (Reader, Commands) {
    let (tell, lines) = mpsc::unbounded_channel();
    (Reader { lines: tell }, Commands { lines })
}

impl Reader {
    /// Hands on every line of `input` until it ends, whether or not anybody
    /// takes them: that it has ended is what the caller waits for.
    pub fn read(&self, mut input: impl BufRead) {
        let mut too_long = false;
        loop {
            let mut line = Vec::new();
            match input
                .by_ref()
                .take(LONGEST as u64)
                .read_until(b'\n', &mut line)
            {
                Ok(0) => return,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return,
            }
            let whole = line.ends_with(b"\n");
            // The rest of a line that is refused already.
            if too_long {
                too_long = !whole;
                continue;
            }
            too_long = !whole && line.len() >= LONGEST;
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let _ = self.lines.send((!too_long).then_some(line));
        }
    }
}

impl Commands {
    /// Answers them out of `line` for as long as this is polled. `None` is a
    /// session with no core: a room alone.
    pub async fn answer(&mut self, line: Option<&CoreLine>, events: &Events) -> Infallible {
        // Members are asked ten at a time within a group, and the groups one
        // after another.
        let mut waiting: VecDeque<(u64, String)> = VecDeque::new();
        let mut running: Option<Running<'_, ()>> = None;
        // Files of rules are taken one after another too, so that those of
        // the last one hold.
        let mut unread: VecDeque<(u64, PathBuf)> = VecDeque::new();
        let mut reading: Option<Running<'_, Rules>> = None;
        let mut open = true;
        loop {
            if let Some(line) = line {
                if running.is_none() {
                    running = waiting.pop_front().map(|(id, group)| {
                        let test = async move {
                            let asked = line.core().check_outbound_group(&group).await;
                            asked.map_err(|error| error.to_string())
                        };
                        (id, Box::pin(test) as _)
                    });
                }
                if reading.is_none() {
                    reading = unread
                        .pop_front()
                        .map(|(id, file)| (id, Box::pin(line.read_rules(file)) as _));
                }
            }
            tokio::select! {
                said = self.lines.recv(), if open => match said {
                    None => open = false,
                    Some(said) => {
                        let (id, command) = match read(said) {
                            Ok(read) => read,
                            Err((id, why)) => {
                                reply(events, id, Err(why));
                                continue;
                            }
                        };
                        let Some(core) = line.map(CoreLine::core) else {
                            reply(events, Some(id), Err(NO_CORE.to_owned()));
                            continue;
                        };
                        match command {
                            Command::Test { group } => waiting.push_back((id, group)),
                            Command::Rules { file } => unread.push_back((id, file)),
                            Command::StopTests {} => {
                                core.cancel_inflight_outbound_probes();
                                for (waited, _) in waiting.drain(..) {
                                    let why = OutboundProbeError::CancelledInFlight;
                                    reply(events, Some(waited), Err(why.to_string()));
                                }
                                reply(events, Some(id), Ok(None));
                            }
                            command => reply(events, Some(id), at_once(core, command)),
                        }
                    }
                },
                (id, done) = over(&mut running) => {
                    running = None;
                    reply(events, Some(id), done.map(|()| None));
                }
                (id, read) = over(&mut reading) => {
                    reading = None;
                    let taken = line.map_or(Err(NO_CORE.to_owned()), |line| line.take_rules(read));
                    reply(events, Some(id), taken.map(closed));
                }
            }
        }
    }
}

/// Resolves when what is under way is over; never while there is nothing.
async fn over<T>(running: &mut Option<Running<'_, T>>) -> (u64, Result<T, String>) {
    match running {
        Some((id, work)) => (*id, work.await),
        None => std::future::pending().await,
    }
}

/// The command of a line and its `id`, or why it is none.
fn read(line: Line) -> Result<(u64, Command), (Option<u64>, String)> {
    let line = line.ok_or_else(|| (None, format!("a command is at most {LONGEST} bytes")))?;
    let mut fields: serde_json::Map<String, Value> =
        serde_json::from_slice(&line).map_err(|error| (None, format!("not a command: {error}")))?;
    let id = fields
        .remove("id")
        .and_then(|id| id.as_u64())
        .ok_or_else(|| (None, "a command has an `id`, a whole number".to_owned()))?;
    serde_json::from_value(Value::Object(fields))
        .map(|command| (id, command))
        .map_err(|error| (Some(id), format!("not a command: {error}")))
}

/// The answer that `count` connections were closed.
fn closed(count: u64) -> Option<Value> {
    Some(json!({ "closed": count }))
}

/// What is answered without waiting for anybody.
fn at_once(core: &Core, command: Command) -> Result<Option<Value>, String> {
    match command {
        Command::Groups {} => Ok(Some(documents::balancers(core))),
        Command::Connections {} => Ok(Some(documents::connections(core))),
        Command::Select { group, member } => match member {
            Some(member) => core.set_outbound_selector_override(&group, &member),
            None => core.clear_outbound_selector_override(&group),
        }
        .and_then(|_| core.close_balancer_connections(&group))
        .map(closed)
        .map_err(|error| error.to_string()),
        Command::CloseGroup { group } => core
            .close_balancer_connections(&group)
            .map(closed)
            .map_err(|error| error.to_string()),
        Command::Close { connection } => ConnectionId::from_raw(connection)
            .ok_or_else(|| "a connection's id is not zero".to_owned())
            .and_then(|id| {
                core.close_connection(id)
                    .map(|_| closed(1))
                    .map_err(|error| error.to_string())
            }),
        Command::Test { .. } | Command::StopTests {} | Command::Rules { .. } => Ok(None),
    }
}

fn reply(events: &Events, id: Option<u64>, answer: Result<Option<Value>, String>) {
    let (result, error) = match answer {
        Ok(result) => (result, None),
        Err(error) => (None, Some(error)),
    };
    events.emit(&Event::Reply {
        id,
        ok: error.is_none(),
        error,
        result,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lines that reach the session out of `input`, `None` for one too
    /// long to be a command.
    fn lines(input: &[u8]) -> Vec<Option<String>> {
        let (reader, mut commands) = channel();
        reader.read(std::io::BufReader::with_capacity(7, input));
        drop(reader);
        std::iter::from_fn(|| commands.lines.blocking_recv())
            .map(|line| line.map(|line| String::from_utf8(line).unwrap().trim_end().to_owned()))
            .collect()
    }

    #[test]
    fn stdin_is_read_by_the_line_and_what_is_too_long_is_passed_over() {
        let long = "x".repeat(3 * LONGEST);
        let input = format!("{{\"id\":1}}\r\n\n  \n{long}\n{{\"id\":2}}\nthe end");
        assert_eq!(
            lines(input.as_bytes()),
            [
                Some("{\"id\":1}".to_owned()),
                None,
                Some("{\"id\":2}".to_owned()),
                Some("the end".to_owned())
            ]
        );
        let just = "y".repeat(LONGEST - 1);
        assert_eq!(
            lines(format!("{just}\nz\n").as_bytes()),
            [Some(just), Some("z".to_owned())]
        );
        assert_eq!(lines(b""), []);
    }

    /// A room alone has no groups and no list of connections.
    #[tokio::test]
    async fn a_session_without_a_core_says_so() {
        #[derive(Clone, Default)]
        struct Printed(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Printed {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let printed = Printed::default();
        let events = Events::to(Box::new(printed.clone()));
        let (reader, mut commands) = channel();
        reader.read(&b"{\"id\":9,\"command\":\"groups\"}\n"[..]);
        drop(reader);
        // It has nothing more to say, and does not end for that.
        let waited = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            commands.answer(None, &events),
        );
        assert!(waited.await.is_err());
        let printed = String::from_utf8(printed.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            printed,
            "{\"event\":\"reply\",\"id\":9,\"ok\":false,\
             \"error\":\"the session has no core\",\"result\":null}\n"
        );
    }

    fn refusal(line: &str) -> (Option<u64>, String) {
        read(Some(line.as_bytes().to_vec())).expect_err(line)
    }

    #[test]
    fn a_command_has_an_id_and_only_the_fields_it_knows() {
        for line in [
            r#"{"id":1,"command":"groups"}"#,
            r#"{"id":1,"command":"select","group":"g1","member":"s1"}"#,
            r#"{"id":1,"command":"select","group":"g1","member":null}"#,
            r#"{"id":1,"command":"select","group":"g1"}"#,
            r#"{"id":1,"command":"test","group":"g1"}"#,
            r#"{"id":1,"command":"stopTests"}"#,
            r#"{"id":1,"command":"connections"}"#,
            r#"{"id":1,"command":"close","connection":7}"#,
            r#"{"id":1,"command":"closeGroup","group":"g1"}"#,
            r#"{"id":1,"command":"rules","file":"/tmp/rules.json"}"#,
        ] {
            let (id, _) = read(Some(line.as_bytes().to_vec())).expect(line);
            assert_eq!(id, 1);
        }
        assert_eq!(refusal(r#"{"command":"groups"}"#).0, None);
        assert_eq!(refusal(r#"{"id":"one","command":"groups"}"#).0, None);
        assert_eq!(refusal("groups").0, None);
        assert_eq!(refusal("[1]").0, None);
        for line in [
            r#"{"id":5}"#,
            r#"{"id":5,"command":"stop"}"#,
            r#"{"id":5,"command":"test"}"#,
            r#"{"id":5,"command":"test","group":"g1","members":["s1"]}"#,
            r#"{"id":5,"command":"rules","routing":{}}"#,
        ] {
            assert_eq!(refusal(line).0, Some(5), "{line}");
        }
        assert!(read(None).is_err());
    }
}
