//! HTTP/2 receive credit handed back within a byte budget.
//!
//! A stream's receive window is what its peer may send before it is read:
//! h2 queues every DATA frame the window lets in. What waits in that queue,
//! and in a transport's own queue after it, is the memory the stream holds;
//! credit the peer has not used holds none. A [`ReceiveGate`] takes bytes of
//! the budget for the queue beyond the flow's floor and, as a reader takes
//! bytes, hands their credit back at once unless the queue holds more than
//! the floor and the gate cannot hold it. Then the credit waits until the
//! gate can: until the windows' part of the budget, less what the other
//! gates hold, covers the queue and the budget can hold it, at the latest
//! until the reader has taken the queue down to the floor. A gate that holds
//! credit back is listed with its budget, whose settler settles it again as
//! bytes come back, while the reader is away ([`SharedGate`]); no gate and
//! no reader waits in the budget's queue. Until then, credit a paused reader
//! took still counts in the connection's window, which h2 releases together
//! with the stream's, so the connection's other streams can wait on it, up
//! to the stream's window. Room in the budget is not enough: while other
//! paused streams' queues hold the windows' part, a paused stream's credit
//! waits on their readers, and a queue larger than the whole part waits on
//! its own reader.
//!
//! The queue is counted as h2 counts it, in payload bytes: received and not
//! released. That is its memory once each frame is read into an allocation of
//! its own; with upstream h2's reader a queued frame is a slice of the
//! connection's read buffer and can hold more.
//!
//! The SETTINGS a handshake sends are unchanged, and so is each WINDOW_UPDATE
//! h2 writes: it still sends one when the credit handed back passes its
//! threshold. Only when that happens moves, and only for a pressed process.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use h2::FlowControl;

use tokio::time::{Duration, Instant};

use crate::memory_budget::{ByteBudget, ReceiveGate, WindowLoan, WithheldCredit};
use crate::stream::h2_bdp::BdpSampler;

/// A stream that read less than a quarter of its window in this long does not
/// need the part it borrowed.
const SLOW_EPOCH: Duration = Duration::from_secs(1);

/// Settles `gate` against what the stream holds now and hands back the
/// credit it grants, less what a slow reader's window gives up; returns how
/// much the gate granted.
fn hand_back(
    gate: &mut ReceiveGate<'_>,
    flow: &mut FlowControl,
    growth: Option<&mut WindowGrowth>,
) -> Result<usize, h2::Error> {
    // h2 counts as used what was received and not released: the queue, and
    // what readers took and the gate still owes.
    let queued = flow.used_capacity().saturating_sub(gate.owed());
    let granted = gate.grant(queued);
    let given_up = growth.map_or(0, |growth| growth.give_up(granted));
    if given_up > 0 {
        flow.release_and_shrink(given_up)?;
    }
    if granted > given_up {
        flow.release_capacity(granted - given_up)?;
    }
    Ok(granted)
}

/// The windows of one connection's streams on a host that opens them small:
/// each grows from `opening` to at most `max` for a reader that keeps up.
#[derive(Clone, Debug)]
pub(crate) struct AdaptiveWindow {
    pub(crate) opening: u32,
    pub(crate) max: u32,
    /// Counts what readers take, and knows the connection's round trip.
    pub(crate) sampler: Arc<BdpSampler>,
}

/// One stream's window beyond its opening size.
///
/// The rule is quic-go's (`maybeAdjustWindowSize`,
/// `internal/flowcontrol/base_flow_controller.go`): a reader that took more
/// than half the window faster than a quarter of the window per round trip is
/// held back by it, and the window doubles. What it grows by is borrowed from
/// what the budget lends to all streams, so however many streams grew before
/// their readers stopped, what their peers may still send is bounded; a
/// stream nobody reads never grows. A reader that has slowed down gives the
/// loan back out of the credit its reads free: credit a peer was given
/// cannot be taken away.
struct WindowGrowth {
    window: AdaptiveWindow,
    loan: WindowLoan<'static>,
    /// When the bytes in `read` began to be counted.
    epoch: Instant,
    read: usize,
    giving_up: bool,
}

impl WindowGrowth {
    fn new(budget: &'static ByteBudget, window: AdaptiveWindow) -> Self {
        Self {
            window,
            loan: WindowLoan::new(budget),
            epoch: Instant::now(),
            read: 0,
            giving_up: false,
        }
    }

    /// Counts `consumed` bytes a reader took by `now` and returns how much
    /// larger the window should be.
    fn due(&mut self, consumed: usize, now: Instant) -> usize {
        self.read = self.read.saturating_add(consumed);
        let window = self.window.opening as usize + self.loan.bytes();
        let elapsed = now.saturating_duration_since(self.epoch);
        let mut due = 0;
        if self.read > window / 2 {
            let windows_read = self.read as f64 / window as f64;
            let held_back = self
                .window
                .sampler
                .rtt()
                .is_some_and(|rtt| elapsed.as_secs_f64() < 4.0 * windows_read * rtt.as_secs_f64());
            if held_back {
                self.giving_up = false;
                due = window.min((self.window.max as usize).saturating_sub(window));
            }
        } else if elapsed < SLOW_EPOCH {
            return 0;
        } else if self.read < window / 4 {
            self.giving_up = true;
        }
        self.epoch = now;
        self.read = 0;
        due
    }

    /// How much of `granted` a slow reader's window gives up, which is given
    /// back to the budget.
    fn give_up(&mut self, granted: usize) -> usize {
        if !self.giving_up {
            return 0;
        }
        let bytes = granted.min(self.loan.bytes());
        self.loan.repay(bytes);
        bytes
    }
}

/// One stream's receive gate and its flow control, shared by the stream's
/// reader and its budget's settler.
///
/// The reader settles it at every read and every `Pending`. A read that
/// leaves credit held back lists it with the budget, whose settler settles
/// it again whenever bytes come back while `B` has room, until it holds
/// nothing back: credit a reader took goes back once the budget can hold the
/// queue, whether or not that reader reads again.
pub(crate) struct SharedGate {
    state: Mutex<GateState>,
}

struct GateState {
    gate: ReceiveGate<'static>,
    /// The stream's flow control, until the gate is closed.
    flow: Option<FlowControl>,
    /// How its window grows, on a host that opens it small.
    growth: Option<WindowGrowth>,
    /// In its budget's list of gates that hold credit back.
    listed: bool,
}

impl SharedGate {
    /// A gate on `budget`, for a stream whose flow control is `flow`, or
    /// given later ([`Self::open`]).
    pub(crate) fn new(budget: &'static ByteBudget, flow: Option<FlowControl>) -> Arc<Self> {
        Self::adaptive(budget, flow, None)
    }

    /// [`Self::new`], for a stream whose window grows as `window` says.
    pub(crate) fn adaptive(
        budget: &'static ByteBudget,
        flow: Option<FlowControl>,
        window: Option<AdaptiveWindow>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GateState {
                gate: ReceiveGate::new(budget),
                flow,
                growth: window.map(|window| WindowGrowth::new(budget, window)),
                listed: false,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The stream's flow control, once the stream is there to read.
    pub(crate) fn open(&self, flow: FlowControl) {
        self.lock().flow = Some(flow);
    }

    /// A reader took `consumed` bytes, or found nothing queued (0): settles
    /// the gate and hands back the credit it grants; returns how much that
    /// was. Lists the gate with its budget if it holds credit back.
    pub(crate) fn hand_back(self: &Arc<Self>, consumed: usize) -> Result<usize, h2::Error> {
        let mut state = self.lock();
        let GateState {
            gate,
            flow,
            growth,
            listed,
        } = &mut *state;
        gate.consumed(consumed);
        let Some(flow) = flow.as_mut() else {
            return Ok(0);
        };
        let due = match growth {
            Some(growth) if consumed > 0 => growth.due(consumed, Instant::now()),
            _ => 0,
        };
        let granted = hand_back(gate, flow, growth.as_mut())?;
        // A stream whose credit the budget holds back is not short of window.
        if due > 0 && gate.owed() == 0 {
            if let Some(growth) = growth {
                let by = growth.loan.borrow(due);
                if by > 0 {
                    flow.extend_window(by)?;
                }
            }
        }
        let list = gate.owed() > 0 && !*listed;
        *listed |= list;
        let budget = gate.budget();
        drop(state);
        if list {
            let gate: Weak<Self> = Arc::downgrade(self);
            budget.list_withheld(gate as Weak<dyn WithheldCredit>);
        }
        Ok(granted)
    }

    /// Ends the stream's part in the budget. Credit its reader took that the
    /// budget held back goes to the connection now, rather than when h2 lets
    /// the stream go; then the queue's bytes of the budget come back, and the
    /// flow control is let go.
    pub(crate) fn close(&self) {
        let mut state = self.lock();
        let GateState {
            gate, flow, growth, ..
        } = &mut *state;
        let owed = gate.owed();
        if let Some(flow) = flow.as_mut().filter(|_| owed > 0) {
            // h2 still counts the owed bytes as received and not released,
            // so it takes them back, and for a stream it has reset it sends
            // no stream WINDOW_UPDATE. An error leaves nothing to return: the
            // connection is gone.
            let _ = flow.release_capacity(owed);
        }
        gate.close();
        *flow = None;
        // The stream is over: its peer has no window left to fill.
        *growth = None;
    }
}

impl WithheldCredit for SharedGate {
    fn settle(&self) {
        let mut state = self.lock();
        let GateState {
            gate, flow, growth, ..
        } = &mut *state;
        if let Some(flow) = flow.as_mut() {
            // An error is the stream's: its reader meets it at its next read.
            let _ = hand_back(gate, flow, growth.as_mut());
        }
    }

    fn still_withheld(&self) -> bool {
        let mut state = self.lock();
        let withheld = state.flow.is_some() && state.gate.owed() > 0;
        // Cleared under the gate's lock, so a read that holds credit back
        // after this lists the gate again.
        state.listed = withheld;
        withheld
    }
}

impl fmt::Debug for SharedGate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        formatter
            .debug_struct("SharedGate")
            .field("held", &state.gate.held())
            .field("owed", &state.gate.owed())
            .field(
                "lent",
                &state.growth.as_ref().map(|growth| growth.loan.bytes()),
            )
            .field("open", &state.flow.is_some())
            .field("listed", &state.listed)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use h2::{client, server};
    use http::{Request, Response};

    use super::*;
    use crate::memory_budget::{BudgetPermits, ByteBudget, ByteBudgetSettings};

    const KIB: usize = 1024;
    const WINDOW: u32 = 256 * 1024;

    /// A server that sends `total` bytes on one response as fast as its
    /// credit lets it; and the client's body.
    async fn download(total: usize) -> (h2::RecvStream, tokio::task::JoinHandle<()>) {
        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = server::Builder::new()
                .initial_connection_window_size(16 * 1024 * 1024)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let (_request, mut respond) = connection.accept().await.unwrap().unwrap();
            tokio::spawn(async move { while connection.accept().await.is_some() {} });
            let mut send = respond.send_response(Response::new(()), false).unwrap();
            let mut left = total;
            while left > 0 {
                send.reserve_capacity(left.min(64 * KIB));
                let granted = std::future::poll_fn(|cx| send.poll_capacity(cx))
                    .await
                    .unwrap()
                    .unwrap();
                send.send_data(Bytes::from(vec![1; granted]), false)
                    .unwrap();
                left -= granted;
            }
            send.send_data(Bytes::new(), true).unwrap();
        });
        let (sender, connection) = client::Builder::new()
            .initial_window_size(WINDOW)
            .initial_connection_window_size(16 * 1024 * 1024)
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        tokio::spawn(connection);
        let mut sender = sender.ready().await.unwrap();
        let request = Request::builder()
            .uri("https://h2-budget.test/")
            .body(())
            .unwrap();
        let (response, _) = sender.send_request(request, true).unwrap();
        (response.await.unwrap().into_body(), server)
    }

    #[tokio::test]
    async fn a_reader_within_the_budget_hands_every_read_back_at_once_and_ends_holding_nothing() {
        // B covers the whole window: no read's credit ever waits, whatever
        // the queue.
        let budget: &'static ByteBudget =
            Box::leak(Box::new(ByteBudget::with_settings(ByteBudgetSettings {
                capacity: 4 * WINDOW as usize,
                floor: 4 * KIB,
            })));
        let (mut body, server) = download(2 * 1024 * 1024).await;
        let mut gate = ReceiveGate::new(budget);
        let mut read = 0;
        let mut most_held = 0;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            read += chunk.len();
            gate.consumed(chunk.len());
            let granted = hand_back(&mut gate, body.flow_control(), None).unwrap();
            assert_eq!(granted, chunk.len(), "the read's credit went back");
            assert_eq!(gate.owed(), 0);
            most_held = most_held.max(gate.held());
        }
        assert_eq!(read, 2 * 1024 * 1024, "through a 256 KiB window");
        assert!(most_held > 0, "the queue never passed the floor");
        hand_back(&mut gate, body.flow_control(), None).unwrap();
        assert_eq!(gate.owed(), 0);
        assert_eq!(
            budget.in_use(),
            0,
            "a stream with nothing queued holds nothing"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_pressed_stream_gets_credit_back_only_with_its_queue_within_the_floor_and_finishes() {
        // Another holder has all of B: the stream's credit goes back only
        // when its reader has taken the queue down to the floor, and the
        // stream still finishes.
        const FLOOR: usize = 4 * KIB;
        let budget: &'static ByteBudget =
            Box::leak(Box::new(ByteBudget::with_settings(ByteBudgetSettings {
                capacity: 64 * KIB,
                floor: FLOOR,
            })));
        let mut other = BudgetPermits::new(budget);
        other.try_hold(64 * KIB);
        let (mut body, server) = download(1024 * 1024).await;
        let mut gate = ReceiveGate::new(budget);
        let mut read = 0;
        let mut held_back = 0;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            read += chunk.len();
            gate.consumed(chunk.len());
            let queued = body.flow_control().used_capacity() - gate.owed();
            let granted = hand_back(&mut gate, body.flow_control(), None).unwrap();
            if queued > FLOOR {
                assert_eq!(granted, 0, "{queued} B queued, beyond the floor");
                held_back += 1;
            } else {
                assert!(granted >= chunk.len(), "within the floor it never waits");
                assert_eq!(gate.owed(), 0);
            }
            assert_eq!(gate.held(), 0, "B has nothing for it");
        }
        assert_eq!(read, 1024 * 1024);
        assert!(held_back > 0, "the queue never passed the floor");
        drop(other);
        server.await.unwrap();
    }
}
