# h2 0.4.20: Go's stream WINDOW_UPDATE policy, Xray's MASQUE client, Go's request headers, stream window grants, the read side's memory and writes of several frames

Source: the complete unchanged-version crates.io `h2` **0.4.20** archive,
SHA256 `7d29020232d6aa3fb1daca64c1127cf662cf97f254ae16c18c05b8ab635fc118`.
Upstream licenses remain intact, and so does the published lockfile apart
from its root entry. `XRAY-PATCH.diff` reconstructs the local source from that
archive with zero fuzz. Run
`scripts/check-vendored-sources.sh` to verify the archive, exact reconstruction,
and the library tests from an isolated copy.

## Package

The copy is the package `xray-h2` 0.4.2002: h2 0.4.20, fork
release 2 (`docs/vendored-forks.md`). The library is still named `h2`.
`XRAY-PATCH.diff` carries that in three more files: the manifest, the root
entry of `Cargo.lock`, and a notice above upstream's README. The manifest
changes the name, version, description, `documentation` and `repository`, and
excludes `Cargo.toml.orig` and `.cargo_vcs_info.json`: both came with
upstream's archive, and cargo writes its own into every package.

## Stream window update threshold

`client::Builder::stream_window_update_threshold(size)` makes a stream's
WINDOW_UPDATE due once `size` bytes of released capacity have accumulated, or
once the update would at least double the window the peer sees. This is the
policy of Go's `x/net/http2` (`inflow.add`, `inflowMinRefresh` = 4 KiB).

Upstream waits until released capacity reaches half of the remaining window.
With a reader that keeps up, that returns about a third of the initial window
at a time: 1.4 MB of a 4 MiB window. At an added 113 ms the sender then runs
short of credit while each update crosses the link, and XHTTP H2 downloads
measured 28% slower than Go's client (`docs/issue28-client-comparison.md`).

The XHTTP H2 client sets Go's 4 KiB on a desktop, and a sixteenth of its
opening stream window, at least 4 KiB, on a memory-constrained host.
Connection-level updates, the server, and every caller that leaves the option
unset keep upstream behavior. Unit tests in
`proto/streams/flow_control.rs` cover the threshold, the doubling rule and the
unchanged default.

## One stream's receive window

Upstream sizes every stream's receive window alike: the only way to grow one
after the handshake is `set_initial_window_size`, a SETTINGS that grows all of
them, stalled streams and later ones included. Two methods of `FlowControl`
change the window of its own stream:

- `extend_window(size)` lets the peer send `size` bytes more on the stream,
  with nothing released: the next WINDOW_UPDATE carries them.
- `release_and_shrink(size)` returns `size` read bytes to the connection's
  window and not to the stream's, which is that much smaller afterwards. No
  frame takes back credit a peer already has.

The XHTTP H2 client uses both on a memory-constrained host. Callers that use
neither keep upstream behavior. A unit test in `proto/streams/recv.rs` covers
the accounting of both windows.

## Waiting for the server's SETTINGS

`client::SendRequest::poll_remote_settings` is ready once the server's first
SETTINGS frame has been applied, or fails once the connection did first.
Xray-core's MASQUE HTTP/2 client sends its extended CONNECT only after that
frame and refuses a server that did not enable the protocol in it; before
it, `is_extended_connect_protocol_enabled` reports `false` for any server.
A waiting task is woken by that frame, a connection error, GOAWAY or EOF.

## Xray-core's MASQUE request header block

Two `client::Builder` options let the MASQUE client write the header block
Xray-core v26.10.31's own HTTP/2 client writes:

- `send_header_table_size_limit(size)` caps the HPACK encoder's dynamic table
  below what the server allows, announcing the smaller table in the first
  header block, as Go's `hpack.Encoder.SetMaxDynamicTableSizeLimit`. Xray
  sets zero: a size update, then every field without indexing.
- `authority_after_method(true)` writes `:authority` right after `:method`,
  before `:scheme` and `:path`, the order of Chrome and of Go's writers.

Callers that leave them unset keep upstream behavior. Unit tests in
`hpack/encoder.rs` and `frame/headers.rs` cover both.

## Go's `net/http` request header block

XDRIVE reaches an HTTP storage the way Xray-core v26.10.31 does, through Go's
`net/http` HTTP/2 client, which writes a request's pseudo-headers as
`:authority`, `:method`, `:path`, `:scheme` (`internal/httpcommon`
`encodeHeaders`). `go_request_pseudo_order(true)` writes that order; it takes
precedence over `authority_after_method`. `go_hpack_choices(true)` now also
indexes as Go's `hpack.Encoder` does: a field goes into the dynamic table
whenever it fits, where upstream never indexes `:path`, `authorization`,
`content-length` and a few other names, nor a field larger than three quarters
of the table. With both, the block is the one Go's encoder writes; with a table
of size zero, as the MASQUE client sets, nothing is indexed either way. Callers
that leave them unset keep upstream behavior; unit tests in `frame/headers.rs`
and `hpack/encoder.rs` cover them.

## Stream receive window grants

`FlowControl::grant_capacity(size)` raises one stream's receive window by
`size` beyond what the stream has received, without touching the connection
window. A WINDOW_UPDATE may raise a window at any time (RFC 9113 section
6.9); upstream offers only `release_capacity`, which returns what a reader
took and releases it at both levels, so every stream keeps the window it
opened with. With the grant a stream can open with a small window and be
given more as its reader shows it uses it. The XHTTP H2 client on
memory-constrained hosts opens streams at the protocol's 65,535 bytes and
grows each one this way.

The update is queued as `release_capacity` queues one, under the stream
window update threshold above; a grant that would take the window the peer
sees past 2^31 - 1 is refused, and a stream that no longer receives sends no
update. Callers that never call it keep upstream behavior. Unit tests in
`proto/streams/recv.rs` cover the announced window and what it admits, the
refusal, the untouched connection window and a closed stream.

## Fuzzing build

`lib.rs` allows `missing_docs` on the `cfg(fuzzing)` bridge module
unconditionally; upstream allows it only with the `unstable` feature. Cargo caps
the lints of registry crates, but this copy is a path dependency, so its
`deny(missing_docs)` applies, and cargo-fuzz's `--cfg fuzzing` build failed on
the undocumented bridge. Behavior is unchanged.

## Frames read into allocations of their own size

`codec::FramedRead` reads each frame by itself: its 9-byte header into an
inline array, then the frame into a `Vec` sized from the length the header
gives, handed to the decoder whole. A frame up to 16,384 B of payload (the
protocol's default maximum) is one allocation of exactly its size; a larger one
starts at 16,384 B and doubles each time it is full of bytes that have arrived,
ending at exactly its size, so while it is read it holds at most
max(16,384 B, 2 × the bytes arrived). Nothing is allocated before the header is
in and its length checked. Between frames the reader holds no heap. A DATA
frame's payload is that allocation, shared with nothing: it leaves its header
behind, since 16,384 B is a size allocators have and 16,393 B is rounded up to
as much as 20 KiB. Any other frame has its header in front.

The cost is reads. The reader never reads past the frame it is reading (at most
the header, then at most the rest of the frame), so a frame with a payload
takes at least two reads, where upstream's one read into its buffer's spare
room could take the end of one frame and the start of the next. Over TLS
(XHTTP, and gRPC over TLS or REALITY) those reads copy out of rustls's
decrypted record, and rustls makes the socket reads itself, so the recv(2)
calls are upstream's. Over cleartext HTTP/2 (gRPC with `security: none`) each
read is a recv(2): about two a 16 KiB DATA frame where upstream made about one,
and two a frame where one 8 KiB read used to take a run of small frames. A
small inline read-ahead would help only small frames: a bulk frame would still
need its second read, since `AsyncRead` cannot read into the frame and a
read-ahead at once. Ghostlane's lines do not use cleartext HTTP/2, so the cost
is taken for the bound.

The handoff `BytesMut::from(Bytes::from(vec))` copies nothing when the `Vec` is
full, and `From<Bytes> for BytesMut` needs `bytes` 1.7.0 or later. The manifest
still says `bytes = "1"`, as upstream's does; both lockfiles pin 1.12.1.

Upstream read through tokio-util's `FramedRead` and `LengthDelimitedCodec`: one
`BytesMut` that reserved each frame's length, was never shrunk, and handed
frames out with `split_to`. A frame queued in a stream then kept alive the
allocation it was cut from, with the bytes of its neighbours, and an
allocation grew to the largest frame, twice its size while another frame was
held. XHTTP's client advertises Go's 1 MiB SETTINGS_MAX_FRAME_SIZE, which the
server sees and which stays; only how the client stores what it reads changes.

Behavior is otherwise upstream's: a length above SETTINGS_MAX_FRAME_SIZE is a
FRAME_SIZE_ERROR as soon as the length's three bytes are in, EOF inside a frame
is the I/O error "bytes remaining on stream", EOF between frames ends the
stream, and after a read error the next poll ends it. Unit tests in
`codec/framed_read.rs` cover each, frames cut at every size, a padded DATA
frame and a HEADERS + CONTINUATION block cut at every byte, the largest frame
the protocol allows (16,777,215 B), a read error inside a frame, a change of
SETTINGS_MAX_FRAME_SIZE between frames, and the allocation sizes.

## Small DATA frames that wait are put together

Each DATA frame a stream's reader has not taken yet is a slot of the
connection's buffer, whatever it carries. Upstream therefore charges a frame of
under 256 B what it lacks to that against a budget, half the connection's
window, and ends the connection with ENHANCE_YOUR_CALM once the budget is
spent: about 39,000 waiting frames of 40 B, 1.5 MB, on a window of 16 MiB. An
application that stops reading while its server goes on sending small messages
gets there, and every other stream on the connection ends with its own.

`Recv::recv_data` puts such a frame into the one before it while that one waits
too and is itself under 256 B, and the two are charged as the one they become.
What waits is then never more than one frame under 256 B at the end of each
queue. Frames of 256 B and more, a response's last frame and everything a
reader takes in time are as upstream has them. Unit tests in
`proto/streams/recv.rs` and `proto/streams/counts.rs` cover what is put
together and what it is charged; `small_frames_wait_for_a_reader_that_stopped`
in `crates/xray-transport/tests/stream_xhttp_h2_tests/receive_window.rs` lets
45,000 of them wait.

## Drained frame buffers give their slots back

`proto::streams::buffer::Buffer`, the slab that queues frames for every stream
of a connection (received DATA waiting for its reader, DATA and HEADERS waiting
to be sent), kept every slot it had grown to: one per frame queued at once, 512
for a 4 MiB window of 8 KiB frames. Once it is empty it now keeps at most 4 KiB
of slots, and gives the rest back. A unit test in `buffer.rs` covers both
sides of that bound.

## Several DATA frames in one write

Upstream writes every DATA frame by itself, its head from the codec's buffer
and its payload from where it lies. An upload then costs a call of the carrier
every 16 KiB, and over TLS a record of its own for what a frame's 9-byte head
pushes out of the first.

`client::Builder::gather_data_frames(most)` copies frames of up to 16 KiB into
the buffer until one write holds `most` of them, or everything that is due:
nothing waits for company. How many a write may take starts at one. It doubles
with every full write the carrier takes at once, halves with every one it makes
wait, since what is gathered behind a queue is only further ahead of the next
stream's frame, and halves after four writes of a frame or less in a row. The
buffer grows with it and is given back once it is down to one. A larger frame
goes out as upstream sends it.

gRPC and XHTTP over HTTP/2 set nine, a relay's 128 KiB in frames of 16 KiB with
the short one its end leaves, and three on a memory-constrained host, whose
relay reads 32 KiB. Callers that leave it unset, and every server, keep
upstream behavior. Unit tests in `codec/framed_write.rs` cover how a write
grows, the bytes on the wire, a carrier that waits, the buffer's return, a
frame larger than the default and the unset option.
