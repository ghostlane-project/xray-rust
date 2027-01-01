//! Thousands of flows at once. Two stacks are joined by a line: whoever the
//! near one connects to is at the far one, and does what its port says.

use super::super::*;
use super::*;
use std::future::poll_fn;
use tokio::sync::Semaphore;

const MTU: u16 = 1420;
const SECOND: Time = 1_000_000;
const NEAR: &str = "10.44.0.2";
const FAR: &str = "198.51.100.7";
/// Sends back what it gets.
const ECHO: u16 = 7;
/// Takes everything.
const DISCARD: u16 = 9;
/// Sends without end.
const SOURCE: u16 = 19;
/// Never answers.
const NOBODY: u16 = 81;

struct World {
    near: Arc<Stack>,
    places: Arc<Semaphore>,
    stop: Stop,
    /// The packets the near stack has sent.
    sent: Arc<AtomicU64>,
}

impl World {
    fn new(limits: FlowLimits, delay: Duration) -> Self {
        Self::in_bursts(limits, delay, Duration::from_nanos(1))
    }

    /// One whose near end is handed what came for it once in every `burst`,
    /// as a radio does it.
    fn in_bursts(limits: FlowLimits, delay: Duration, burst: Duration) -> Self {
        let (near, near_runner, from_near, to_near) = stack(NEAR, limits);
        let (far, far_runner, from_far, to_far) = stack(FAR, FlowLimits::DESKTOP);
        let stop = Stop::new();
        tokio::spawn(near_runner.run(stop.clone()));
        tokio::spawn(far_runner.run(stop.clone()));
        let sent = Arc::<AtomicU64>::default();
        tokio::spawn(join(
            far,
            (from_near, to_far),
            (from_far, to_near),
            (delay, burst),
            Arc::clone(&sent),
        ));
        Self {
            near,
            places: Arc::new(Semaphore::new(limits.tcp())),
            stop,
            sent,
        }
    }

    fn begin(&self, port: u16) -> Tcp {
        let place = Arc::clone(&self.places).try_acquire_owned().unwrap();
        let far = SocketAddr::new(FAR.parse().unwrap(), port);
        self.near
            .connect(NEAR.parse().unwrap(), far, place)
            .unwrap()
    }

    async fn connect(&self, port: u16) -> Tcp {
        let flow = self.begin(port);
        poll_fn(|cx| flow.poll_open(cx)).await.unwrap();
        flow
    }

    fn held(&self) -> usize {
        self.near.common.memory.held()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop.close();
    }
}

type FromStack = mpsc::Receiver<Bytes>;
type ToStack = mpsc::Sender<Bytes>;
type Bare = (Arc<Stack>, Runner<Packets>, FromStack, ToStack);

fn stack(address: &str, limits: FlowLimits) -> Bare {
    let (out, packets) = mpsc::channel(IP_PACKET_QUEUE);
    let (to_stack, incoming) = mpsc::channel(IP_PACKET_QUEUE);
    let address = address.parse().unwrap();
    let stack = Stack::new(&[address], MTU, limits, Egress::Tunnel(out));
    let runner = Runner::new(Arc::clone(&stack), Packets::new(incoming));
    (stack, runner, packets, to_stack)
}

/// Carries the packets of two stacks to one another, `delay` later, and to
/// the near one when the next `burst` is due. A first segment opens the
/// connection at the far end too.
async fn join(
    far: Arc<Stack>,
    (mut from_near, to_far): (FromStack, ToStack),
    (mut from_far, to_near): (FromStack, ToStack),
    (delay, burst): (Duration, Duration),
    sent: Arc<AtomicU64>,
) {
    let began = Instant::now();
    let places = Arc::new(Semaphore::new(Semaphore::MAX_PERMITS));
    // The first segments that wait for that of the other end.
    let mut greetings = HashMap::new();
    let mut later: VecDeque<(Instant, &ToStack, Bytes)> = VecDeque::new();
    loop {
        let due = later.front().map(|(at, ..)| *at);
        let (packet, up) = tokio::select! { biased;
            () = async { tokio::time::sleep_until(due.unwrap()).await }, if due.is_some() => {
                let (_, to, packet) = later.pop_front().unwrap();
                if to.send(packet).await.is_err() {
                    return;
                }
                continue;
            }
            packet = from_far.recv() => (packet, false),
            packet = from_near.recv() => (packet, true),
        };
        let Some(packet) = packet else { return };
        sent.fetch_add(u64::from(up), Ordering::Relaxed);
        let (key, greets) = {
            let packet = packet::read(&packet).unwrap();
            let greets = segment(&packet).is_some_and(|segment| segment.flags == SYN);
            let key = if up {
                (packet.remote, packet.local)
            } else {
                (packet.local, packet.remote)
            };
            (key, greets)
        };
        let at = Instant::now() + delay;
        match (greets, up) {
            (true, true) if key.1.port() == NOBODY => {}
            (true, true) => {
                if greetings.insert(key, packet).is_none() {
                    let place = Arc::clone(&places).try_acquire_owned().unwrap();
                    let flow = far.connect_from(lock(&far.table), key.1, key.0, place);
                    tokio::spawn(serve(flow, key.1.port()));
                }
            }
            (true, false) => {
                let first = greetings.get(&key).unwrap();
                later.push_back((at, &to_far, answer(first, &packet).into()));
                later.push_back((at + delay, &to_near, answer(&packet, first).into()));
            }
            (false, true) => later.push_back((at, &to_far, packet)),
            (false, false) => {
                let burst = burst.as_nanos() as u64;
                let due = (at - began).as_nanos() as u64;
                let at = began + Duration::from_nanos(due.next_multiple_of(burst));
                later.push_back((at, &to_near, packet));
            }
        }
    }
}

async fn serve(flow: Tcp, port: u16) {
    let mut space = vec![0; 64 * 1024];
    let stream = Stream::new();
    let mut place = 0;
    loop {
        if port == SOURCE {
            let data = stream.at(place, 64 * 1024);
            if write(&flow, data).await.is_err() {
                return;
            }
            place += data.len() as u64;
            continue;
        }
        match read(&flow, &mut space).await {
            Ok(0) => {
                flow.finish();
                return;
            }
            Ok(count) => {
                if port == ECHO && write(&flow, &space[..count]).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

async fn read(flow: &Tcp, space: &mut [u8]) -> io::Result<usize> {
    let mut out = ReadBuf::new(space);
    poll_fn(|cx| flow.poll_read(cx, &mut out)).await?;
    Ok(out.filled().len())
}

async fn read_exact(flow: &Tcp, mut space: &mut [u8]) {
    while !space.is_empty() {
        let count = read(flow, space).await.unwrap();
        assert_ne!(count, 0, "the end came early");
        space = &mut space[count..];
    }
}

async fn write(flow: &Tcp, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let count = poll_fn(|cx| flow.poll_write(cx, data)).await?;
        data = &data[count..];
    }
    Ok(())
}

/// Reads `bytes` of what a source sends from `place` on.
async fn take(flow: &Tcp, stream: &Stream, place: &mut u64, bytes: u64) {
    let mut space = vec![0; 128 * 1024];
    let end = *place + bytes;
    while *place < end {
        let count = read(flow, &mut space).await.unwrap();
        stream.check(*place, &space[..count]);
        *place += count as u64;
    }
}

/// All of them to one place, and every one of them carries while all the
/// others are open.
#[tokio::test(start_paused = true)]
async fn thousands_are_open_at_once_and_all_carry() {
    for limits in [
        FlowLimits::LOW_MEMORY,
        FlowLimits::MOBILE,
        FlowLimits::DESKTOP.with_tcp(8192, 0).unwrap(),
    ] {
        let world = World::new(limits, Duration::from_millis(1));
        let count = limits.tcp();
        assert!(count >= 1024);
        let flows: Vec<_> = (0..count).map(|_| world.begin(ECHO)).collect();
        for flow in &flows {
            poll_fn(|cx| flow.poll_open(cx)).await.unwrap();
        }
        for round in 0..2u32 {
            for (index, flow) in flows.iter().enumerate() {
                let data = [index as u32, round].map(u32::to_be_bytes).concat();
                write(flow, &data).await.unwrap();
            }
            for (index, flow) in flows.iter().enumerate() {
                let mut data = [0; 8];
                read_exact(flow, &mut data).await;
                let expected = [index as u32, round].map(u32::to_be_bytes).concat();
                assert_eq!(data, expected[..]);
            }
        }
        assert_eq!(world.places.available_permits(), 0);
        assert_eq!(lock(&world.near.table).tcp.len(), count);
        drop(flows);
        assert_eq!(world.places.available_permits(), count);
        while !lock(&world.near.table).tcp.is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

/// The far end of a connection that takes everything, one segment at a time.
fn discard(packet: &[u8]) -> Bytes {
    let packet = packet::read(packet).unwrap();
    let segment = segment(&packet).unwrap();
    let ends = Ends::new(packet.local, packet.remote);
    let mut header = Header {
        sequence: segment.acknowledged,
        acknowledged: segment.sequence.wrapping_add(segment.data.len() as u32),
        flags: ACK,
        window: u16::MAX,
    };
    let mut options = Written::NONE;
    if segment.has(SYN) {
        header.flags |= SYN;
        header.acknowledged = header.acknowledged.wrapping_add(1);
        options = Written::raw(&[2, 4, 5, 100, 1, 1, 4, 2]);
    }
    let mut bytes = vec![0; ends.network_header() + TCP_HEADER + options.len()];
    ends.write_segment(&mut bytes, header, &options, |_| {});
    bytes.into()
}

/// What an open flow holds when nothing goes through it, everything that
/// knows of it included, and whatever went through it before.
#[tokio::test(start_paused = true)]
async fn an_idle_flow_holds_little_more_than_a_kilobyte() {
    const FLOWS: usize = 4000;
    let (near, runner, mut packets, to_near) = stack(NEAR, FlowLimits::DESKTOP);
    let stop = Stop::new();
    tokio::spawn(runner.run(stop.clone()));
    let far = tokio::spawn(async move {
        while let Some(packet) = packets.recv().await {
            if to_near.send(discard(&packet)).await.is_err() {
                return;
            }
        }
    });
    let places = Arc::new(Semaphore::new(FLOWS));
    let mut flows = Vec::with_capacity(FLOWS);
    let before = crate::pages::tests::held();
    let each = || (crate::pages::tests::held() - before) / FLOWS as isize;
    for _ in 0..FLOWS {
        let place = Arc::clone(&places).try_acquire_owned().unwrap();
        let to = SocketAddr::new(FAR.parse().unwrap(), DISCARD);
        let flow = near.connect(NEAR.parse().unwrap(), to, place).unwrap();
        poll_fn(|cx| flow.poll_open(cx)).await.unwrap();
        flows.push(flow);
    }
    assert!(each() < 1400, "{} bytes", each());
    for flow in &flows {
        write(flow, &[7; 40_000]).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(each() < 1400, "{} bytes", each());
    assert!(lock(&near.alarms).is_empty(), "nothing is waited for");
    assert_eq!(near.common.memory.held(), 0);
    assert!(near.common.memory.spare.is_empty());
    stop.close();
    far.await.unwrap();
}

/// The first of a burst's packets fill what is read at once. That says
/// nothing of how fast this end is, and is no reason to hold the window back.
#[tokio::test(start_paused = true)]
async fn a_window_grows_when_packets_come_in_bursts() {
    for limits in [FlowLimits::MOBILE, FlowLimits::DESKTOP] {
        let (delay, burst) = (Duration::from_millis(50), Duration::from_millis(20));
        let world = World::in_bursts(limits, delay, burst);
        let flow = world.connect(SOURCE).await;
        let (stream, mut place) = (Stream::new(), 0);
        let began = Instant::now();
        take(&flow, &stream, &mut place, 16 << 20).await;
        let took = began.elapsed();
        assert!(took < Duration::from_secs(3), "{limits:?}: {took:?}");
    }
}

#[test]
fn a_queue_that_stands_is_none_that_a_burst_made() {
    const STEP: Time = STANDS / 20;
    // Reads that are full and one now and then that is not.
    let mut pace = Pace::default();
    pace.look(true, SECOND);
    for look in 1..200 {
        let said = pace.look(look % 15 == 0, SECOND + look * STEP);
        assert_ne!(said, Some(true), "{look}");
    }
    // Full ones alone, until there is an end of them.
    let mut now = 2 * SECOND;
    pace.look(true, now);
    let mut look = |emptied| {
        now += STEP;
        pace.look(emptied, now)
    };
    let said: Vec<_> = (0..60).filter_map(|_| look(false)).collect();
    assert_eq!(said, [true, true, true]);
    assert_eq!(look(true), None);
    assert_eq!((0..19).find_map(|_| look(false)), Some(false));
    // A pause, and then a burst.
    let mut pace = Pace::default();
    pace.look(false, SECOND);
    assert_eq!(pace.look(false, 3 * SECOND), Some(false));
}

/// How long it takes a flow to take 8 MiB, on the clock on the wall.
async fn wall_time(world: &World) -> std::time::Duration {
    let flow = world.connect(SOURCE).await;
    let stream = Stream::new();
    let began = std::time::Instant::now();
    take(&flow, &stream, &mut 0, 8 * MIB as u64).await;
    began.elapsed()
}

#[tokio::test(start_paused = true)]
async fn a_flow_beside_thousands_of_idle_ones_costs_what_it_costs_alone() {
    let world = World::new(FlowLimits::DESKTOP, Duration::from_millis(1));
    let mut alone = Duration::MAX;
    for _ in 0..3 {
        alone = alone.min(wall_time(&world).await);
    }
    let mut idle = Vec::new();
    for _ in 0..4000 {
        idle.push(world.connect(DISCARD).await);
    }
    let mut beside = Duration::MAX;
    for _ in 0..3 {
        beside = beside.min(wall_time(&world).await);
    }
    assert!(beside < 2 * alone, "{beside:?} and alone {alone:?}");
}

/// Eight have grown their windows as far as they go, and stop reading. The
/// memory stays within its bound, and one that reads goes on.
#[tokio::test(start_paused = true)]
async fn readers_that_stop_hold_nobody_back() {
    for limits in [
        FlowLimits::LOW_MEMORY,
        FlowLimits::MOBILE,
        FlowLimits::DESKTOP,
    ] {
        let world = World::new(limits, Duration::from_millis(25));
        let stream = Stream::new();
        let mut flows = Vec::new();
        for _ in 0..8 {
            flows.push((world.connect(SOURCE).await, 0));
        }
        for _ in 0..16 {
            for (flow, place) in &mut flows {
                take(flow, &stream, place, limits.window() as u64 / 8).await;
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let held = world.held();
        let bound = limits.memory() + 64 * 1024;
        assert!(held > limits.memory() / 4, "{limits:?}: {held}");
        assert!(held <= bound, "{limits:?}: {held}");

        let flow = world.connect(SOURCE).await;
        let mut place = 0;
        let began = Instant::now();
        while place < 16 * MIB as u64 {
            take(&flow, &stream, &mut place, 1).await;
            assert!(world.held() <= bound);
        }
        let took = began.elapsed();
        // At 64 KiB a round trip this would take 13 s.
        assert!(took < Duration::from_secs(5), "{limits:?}: {took:?}");
        // Those that stopped go on as well.
        for (flow, place) in &mut flows {
            take(flow, &stream, place, 6 * MIB as u64).await;
        }
    }
}

/// The far applications of these read nothing: what is written is held until
/// it has arrived, within the bound for all.
#[tokio::test(start_paused = true)]
async fn writers_share_the_memory_for_what_has_not_arrived() {
    let limits = FlowLimits::LOW_MEMORY;
    let world = World::new(limits, Duration::from_millis(25));
    let mut flows = Vec::new();
    for _ in 0..200 {
        flows.push(world.begin(NOBODY));
    }
    for flow in &flows {
        let write = write(flow, &[7; MIB]);
        let written = tokio::time::timeout(Duration::from_millis(1), write).await;
        assert!(written.is_err(), "nobody takes it");
    }
    let held = world.held();
    // Each has a segment at least, however little is left.
    assert!(held > limits.memory() / 2, "{held}");
    assert!(held <= limits.memory() + flows.len() * 2048, "{held}");
    // One that begins now still carries.
    let flow = world.connect(ECHO).await;
    let data = [9; 100_000];
    let mut back = vec![0; data.len()];
    let (written, ()) = tokio::join!(write(&flow, &data), read_exact(&flow, &mut back));
    written.unwrap();
    assert!(back == data);
    drop(flows);
    drop(flow);
    assert_eq!(world.held(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_datagram_is_kept_for_who_reads_and_not_for_who_does_not() {
    let (near, runner, mut packets, to_near) = stack(NEAR, FlowLimits::MOBILE);
    let stop = Stop::new();
    tokio::spawn(runner.run(stop.clone()));
    let places = Arc::new(Semaphore::new(2));
    let far: SocketAddr = SocketAddr::new(FAR.parse().unwrap(), 53);
    let open = || {
        let place = Arc::clone(&places).try_acquire_owned().unwrap();
        near.open_udp(NEAR.parse().unwrap(), far, place).unwrap()
    };
    let (reads, stopped) = (open(), open());
    for index in 0..2000u32 {
        for flow in [&reads, &stopped] {
            flow.send(&index.to_be_bytes()).unwrap();
            let packet = packets.recv().await.unwrap();
            let packet = packet::read(&packet).unwrap();
            let Content::Datagram(asked) = packet.content else {
                panic!("a datagram");
            };
            let ends = Ends::new(packet.local, packet.remote);
            let reply = [asked, &[7; 1000]].concat();
            let mut bytes = vec![0; ends.datagram_size(reply.len())];
            ends.write_datagram(&mut bytes, &reply);
            to_near.send(bytes.into()).await.unwrap();
        }
        let reply = reads.receive().await.unwrap();
        assert_eq!(reply[..4], index.to_be_bytes());
    }
    let held = near.common.memory.held();
    assert!((DATAGRAMS..DATAGRAMS + 1100).contains(&held), "{held}");
    // The first ones, in order.
    for index in 0..200u32 {
        let reply = stopped.receive().await.unwrap();
        assert_eq!(reply[..4], index.to_be_bytes());
    }
    drop(stopped);
    assert_eq!(near.common.memory.held(), 0);
    assert_eq!(places.available_permits(), 1);
    stop.close();
    assert!(matches!(reads.receive().await, Err(Error::Closed)));
    assert!(matches!(reads.send(b"late"), Err(Error::Closed)));
}

/// Segments for connections nobody has are refused, but they cannot make the
/// stack hold an answer for each.
#[tokio::test(start_paused = true)]
async fn a_flood_for_nobody_is_refused_within_a_bound() {
    let (near, runner, mut packets, to_near) = stack(NEAR, FlowLimits::MOBILE);
    let stop = Stop::new();
    tokio::spawn(runner.run(stop.clone()));
    let near_address: IpAddr = NEAR.parse().unwrap();
    for port in 1..5000 {
        let ends = Ends::new(
            SocketAddr::new(FAR.parse().unwrap(), 443),
            SocketAddr::new(near_address, port),
        );
        let header = Header {
            sequence: 5,
            acknowledged: 77,
            flags: ACK,
            window: 100,
        };
        let mut bytes = vec![0; ends.network_header() + TCP_HEADER];
        ends.write_segment(&mut bytes, header, &Written::NONE, |_| {});
        to_near.send(bytes.into()).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(lock(&near.queue).speakers.len() <= REFUSALS);
    let mut refusals = 0;
    while let Ok(packet) = tokio::time::timeout(Duration::from_millis(1), packets.recv()).await {
        let packet = packet.unwrap();
        let packet = packet::read(&packet).unwrap();
        let refusal = segment(&packet).unwrap();
        assert_eq!((refusal.flags, refusal.sequence), (packet::RST, 77));
        refusals += 1;
    }
    assert!((REFUSALS..=REFUSALS + IP_PACKET_QUEUE).contains(&refusals));
    stop.close();
}

/// Applications on several threads, and the stack's task on any of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flows_on_many_threads_keep_their_bytes_apart() {
    const FLOWS: usize = 64;
    const BYTES: usize = 512 * 1024;
    let world = Arc::new(World::new(FlowLimits::MOBILE, Duration::ZERO));
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..FLOWS {
        let world = Arc::clone(&world);
        tasks.spawn(async move {
            let flow = Arc::new(world.connect(ECHO).await);
            let stream = Stream::new();
            let writer = tokio::spawn({
                let flow = Arc::clone(&flow);
                let data: Vec<_> = (0..BYTES)
                    .map(|place| stream.0[(place + index) % Stream::PERIOD])
                    .collect();
                async move {
                    for part in data.chunks(10_007) {
                        write(&flow, part).await.unwrap();
                    }
                    flow.finish();
                }
            });
            let mut back = Vec::new();
            let mut space = vec![0; 30_011];
            loop {
                let count = read(&flow, &mut space).await.unwrap();
                if count == 0 {
                    break;
                }
                back.extend_from_slice(&space[..count]);
            }
            writer.await.unwrap();
            assert_eq!(back.len(), BYTES);
            stream.check(index as u64, &back);
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
    assert_eq!(world.places.available_permits(), FlowLimits::MOBILE.tcp());
    assert_eq!(world.held(), 0);
}

/// An application that asks and waits does not make the stack send more than
/// it has to say.
#[tokio::test(start_paused = true)]
async fn a_question_and_its_answer_take_few_packets() {
    let world = World::new(FlowLimits::DESKTOP, Duration::from_millis(10));
    let flow = world.connect(ECHO).await;
    let before = world.sent.load(Ordering::Relaxed);
    let began = Instant::now();
    for _ in 0..200 {
        write(&flow, b"question").await.unwrap();
        read_exact(&flow, &mut [0; 8]).await;
    }
    let sent = world.sent.load(Ordering::Relaxed) - before;
    // One each, and some acknowledgments of their own while it is new.
    assert!(sent <= 200 + 70, "{sent}");
    assert!(began.elapsed() < Duration::from_millis(200 * 21));
}

/// With room for one packet at a time, whoever has much to say does not keep
/// the others from saying something.
#[tokio::test(start_paused = true)]
async fn flows_take_turns_at_a_narrow_way_out() {
    let (out, mut packets) = mpsc::channel(1);
    let (to_near, incoming) = mpsc::channel(IP_PACKET_QUEUE);
    let address: IpAddr = NEAR.parse().unwrap();
    let near = Stack::new(&[address], MTU, FlowLimits::DESKTOP, Egress::Tunnel(out));
    let stop = Stop::new();
    let runner = Runner::new(Arc::clone(&near), Packets::new(incoming));
    tokio::spawn(runner.run(stop.clone()));
    let places = Arc::new(Semaphore::new(4));
    let place = || Arc::clone(&places).try_acquire_owned().unwrap();
    let far = |port| SocketAddr::new(FAR.parse().unwrap(), port);
    let mut tcp = Vec::new();
    for port in [1, 2] {
        tcp.push(near.connect(address, far(port), place()).unwrap());
        let greeting = packets.recv().await.unwrap();
        to_near.send(discard(&greeting)).await.unwrap();
        poll_fn(|cx| tcp[tcp.len() - 1].poll_open(cx))
            .await
            .unwrap();
        packets.recv().await.unwrap();
    }
    let udp = [3, 4].map(|port| near.open_udp(address, far(port), place()).unwrap());
    // One fills the way out before the others begin.
    write(&tcp[0], &[7; 20_000]).await.unwrap();
    write(&tcp[1], &[7; 20_000]).await.unwrap();
    for flow in &udp {
        for _ in 0..PACKET_QUEUE {
            assert_eq!(flow.send(b"now").unwrap(), UdpSendOutcome::Accepted);
        }
        assert_eq!(flow.send(b"more").unwrap(), UdpSendOutcome::DroppedFull);
    }
    let mut ports = Vec::new();
    for _ in 0..16 {
        let packet = packets.recv().await.unwrap();
        ports.push(packet::read(&packet).unwrap().local.port());
    }
    for port in 1..=4 {
        let count = ports.iter().filter(|other| **other == port).count();
        assert!((3..=5).contains(&count), "{ports:?}");
    }
    stop.close();
}

/// Everything it wants is there: other tasks of the thread still run.
#[tokio::test]
async fn an_application_that_never_waits_lets_others_run() {
    let world = World::new(FlowLimits::DESKTOP, Duration::ZERO);
    let flow = world.connect(SOURCE).await;
    // Enough for all of the single bytes below lies there.
    while world.held() < 60_000 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let turns = Arc::<AtomicU64>::default();
    let others = tokio::spawn({
        let turns = Arc::clone(&turns);
        async move {
            loop {
                turns.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        }
    });
    for _ in 0..30_000 {
        read_exact(&flow, &mut [0; 1]).await;
    }
    others.abort();
    let turns = turns.load(Ordering::Relaxed);
    assert!(turns >= 100, "{turns}");
}
