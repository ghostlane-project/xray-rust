#ifndef XRAY_FFI_H
#define XRAY_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum XrayStatus {
  XRAY_STATUS_OK = 0,
  XRAY_STATUS_NULL_ARGUMENT = 1,
  XRAY_STATUS_INVALID_UTF8 = 2,
  XRAY_STATUS_CONFIG_ERROR = 3,
  XRAY_STATUS_CORE_NOT_LOADED = 4,
  XRAY_STATUS_RUNTIME_ERROR = 5,
  XRAY_STATUS_NO_PACKET = 6,
  XRAY_STATUS_BUFFER_TOO_SMALL = 7,
  XRAY_STATUS_TUN_ERROR = 8,
  XRAY_STATUS_INVALID_ARGUMENT = 9,
  XRAY_STATUS_PANIC = 255
} XrayStatus;

typedef struct XrayTunStats {
  /* Set to the writable allocation size before calling xray_tun_stats. ABI
   * major 1 accepts the original prefix through
   * tun_fd_write_batch_max_packets and never writes more than this size. */
  size_t struct_size;
  uint64_t inbound_packets;
  uint64_t outbound_packets;
  uint64_t dropped_packets;
  uint64_t inbound_dropped_packets;
  uint64_t outbound_dropped_packets;
  uint64_t tcp_stack_to_remote_bytes;
  uint64_t tcp_remote_written_bytes;
  uint64_t tcp_remote_read_bytes;
  uint64_t tcp_backpressure_events;
  uint64_t tcp_stack_to_remote_backpressure_events;
  uint64_t tcp_remote_to_stack_backpressure_events;
  uint64_t tcp_remote_write_batches;
  uint64_t tcp_remote_write_batch_messages;
  uint64_t tcp_remote_write_batch_max_messages;
  uint64_t tcp_remote_write_batch_max_bytes;
  uint64_t tcp_remote_write_wait_events;
  uint64_t tcp_remote_write_wait_ms_total;
  uint64_t tcp_remote_write_wait_ms_max;
  uint64_t tcp_remote_flush_wait_events;
  uint64_t tcp_remote_flush_wait_ms_total;
  uint64_t tcp_remote_flush_wait_ms_max;
  uint64_t tcp_pending_remote_bytes;
  uint64_t tcp_pending_remote_flows;
  uint64_t tcp_pending_remote_max_bytes;
  uint64_t tcp_pending_upload_bytes;
  uint64_t tcp_pending_upload_max_bytes;
  uint64_t tcp_pending_total_bytes;
  uint64_t tcp_remote_buffer_limit_bytes;
  uint64_t tcp_buffer_hard_limit_bytes;
  uint64_t tcp_remote_buffer_pressure_active;
  uint64_t tcp_remote_write_errors;
  uint64_t tcp_remote_closed_events;
  uint64_t tcp_remote_read_errors;
  uint64_t tcp_open_errors;
  uint64_t tcp_open_events;
  uint64_t tcp_open_duration_ms_total;
  uint64_t tcp_open_duration_ms_max;
  uint64_t tcp_first_byte_events;
  uint64_t tcp_first_byte_duration_ms_total;
  uint64_t tcp_first_byte_duration_ms_max;
  uint64_t tcp443_open_events;
  uint64_t tcp443_open_duration_ms_total;
  uint64_t tcp443_open_duration_ms_max;
  uint64_t tcp443_first_byte_events;
  uint64_t tcp443_first_byte_duration_ms_total;
  uint64_t tcp443_first_byte_duration_ms_max;
  uint64_t active_tcp_flows;
  uint64_t active_udp_flows;
  uint64_t udp_flow_limit;
  uint64_t udp_budget_drops;
  uint64_t udp_evicted_flows;
  uint64_t udp_channel_dropped_packets;
  uint64_t udp_remote_open_events;
  uint64_t udp_remote_udp443_open_events;
  uint64_t udp_remote_written_bytes;
  uint64_t udp_remote_read_bytes;
  uint64_t udp_open_errors;
  uint64_t udp_vision_udp443_rejections;
  uint64_t udp_remote_write_errors;
  uint64_t udp_remote_read_errors;
  uint64_t udp_remote_closed_events;
  uint64_t udp_quic_blocked_packets;
  uint64_t inbound_queue_depth;
  uint64_t outbound_queue_depth;
  uint64_t inbound_queue_max_packets;
  uint64_t outbound_queue_max_packets;
  uint64_t tun_fd_write_batches;
  uint64_t tun_fd_write_batch_packets;
  uint64_t tun_fd_write_batch_max_packets;
  uint64_t tun_fd_read_loop_exits;
  uint64_t tun_fd_write_loop_exits;
  uint64_t tun_fd_transient_io_errors;
  uint64_t udp_oversize_datagrams;
  /* ABI 1.19: TUN path counters, always on, wrapping modulo 2^64; subtract
   * two snapshots. Loop turns and stack polls; the fd pump's read calls,
   * reads that would block (EAGAIN), and write calls (EAGAIN included). */
  uint64_t tun_loop_turns;
  uint64_t tun_stack_polls;
  uint64_t tun_fd_read_calls;
  uint64_t tun_fd_read_would_block;
  uint64_t tun_fd_write_calls;
} XrayTunStats;

typedef enum XrayTunFdPacketFormat {
  XRAY_TUN_FD_PACKET_FORMAT_RAW_IP = 0,
  XRAY_TUN_FD_PACKET_FORMAT_DARWIN_UTUN = 1
} XrayTunFdPacketFormat;

typedef enum XrayTunFdClosePolicy {
  XRAY_TUN_FD_CLOSE_POLICY_BORROWED = 0,
  XRAY_TUN_FD_CLOSE_POLICY_OWNED = 1
} XrayTunFdClosePolicy;

typedef enum XrayTunRuntimeProfile {
  XRAY_TUN_RUNTIME_PROFILE_DEFAULT = 0,
  XRAY_TUN_RUNTIME_PROFILE_MOBILE = 1,
  XRAY_TUN_RUNTIME_PROFILE_DESKTOP = 2,
  XRAY_TUN_RUNTIME_PROFILE_LOW_MEMORY = 3,
  XRAY_TUN_RUNTIME_PROFILE_THROUGHPUT = 4,
  XRAY_TUN_RUNTIME_PROFILE_MOBILE_PLUS = 5
} XrayTunRuntimeProfile;

typedef enum XrayDnsBootstrapMode {
  XRAY_DNS_BOOTSTRAP_MODE_SYSTEM = 0,
  XRAY_DNS_BOOTSTRAP_MODE_STATIC_ONLY = 1
} XrayDnsBootstrapMode;

typedef enum XrayTcpSlowFlowKind {
  XRAY_TCP_SLOW_FLOW_KIND_UNKNOWN = 0,
  XRAY_TCP_SLOW_FLOW_KIND_OPEN = 1,
  XRAY_TCP_SLOW_FLOW_KIND_FIRST_BYTE = 2
} XrayTcpSlowFlowKind;

typedef struct XrayTcpSlowFlowEvent {
  XrayTcpSlowFlowKind kind;
  uint64_t open_duration_ms;
  uint64_t first_byte_duration_ms;
} XrayTcpSlowFlowEvent;

typedef struct XrayTcpFlowSummaryEvent {
  uint64_t closed;
  uint64_t duration_ms;
  uint64_t open_duration_ms;
  uint64_t first_byte_duration_ms;
  uint64_t remote_read_bytes;
  uint64_t ms_to_64kib;
  uint64_t ms_to_128kib;
  uint64_t ms_to_256kib;
  uint64_t ms_to_512kib;
  uint64_t ms_to_1mib;
} XrayTcpFlowSummaryEvent;

typedef struct XrayTcpRemoteWriteSlowEvent {
  uint64_t duration_ms;
  uint64_t bytes;
  uint64_t messages;
} XrayTcpRemoteWriteSlowEvent;

typedef struct XrayTcpOpenErrorEvent {
  uint64_t reserved;
} XrayTcpOpenErrorEvent;

typedef struct XrayUdpSlowFlowEvent {
  uint64_t first_response_duration_ms;
  uint64_t written_bytes;
  uint64_t read_bytes;
} XrayUdpSlowFlowEvent;

typedef struct XrayUdpResponseGapEvent {
  uint64_t response_gap_duration_ms;
  uint64_t written_bytes;
  uint64_t read_bytes;
} XrayUdpResponseGapEvent;

typedef struct XrayUdpQuicBlockedEvent {
  uint64_t bytes;
} XrayUdpQuicBlockedEvent;

typedef struct XrayCoreHandle XrayCoreHandle;
typedef struct XrayError XrayError;
typedef int32_t (*XraySocketProtectCallback)(int32_t fd, void *user_data);

/* ABI 1.11: original application tuple before FakeDNS restoration. Ports are
 * host-endian, addresses network byte order. IPv4 uses the first 4 bytes. */
typedef struct XrayTunFlow {
  uint64_t id;
  uint8_t protocol; /* TCP=6, UDP=17 */
  uint8_t address_family; /* 4 or 6 */
  uint16_t source_port;
  uint16_t destination_port;
  uint16_t reserved;
  uint8_t source_address[16];
  uint8_t destination_address[16];
} XrayTunFlow;
typedef int32_t (*XrayTunAdmissionCallback)(const XrayTunFlow *flow, void *user_data);
typedef void (*XrayTunAdmissionRelease)(void *user_data);

/* Register before config load. Return 1 to allow, any other value to deny.
 * timeout_ms: 1..5000, fail_open: 0/1 for timeout or unavailable host workers.
 * Callbacks run concurrently on four process-wide workers with a bounded queue.
 * A timeout bounds the decision; it does not interrupt callback execution.
 * On success ownership transfers: release runs exactly once after all callbacks
 * retire, possibly after core_free and on any thread. On failure ownership stays
 * with the caller. release is mandatory for a non-null callback. Both callbacks
 * must return promptly, never unwind, and never call core lifecycle methods.
 * Callback code/context must remain valid until release. flow is borrowed only
 * during the call. To clear, pass NULL for callback/release/user_data.
 * Disabled by default. Opting in drops unsupported IP protocols/fragments.
 * TCP denials reset the local flow; UDP denials drop until 60 seconds idle. */
XrayStatus xray_core_set_tun_admission(
    XrayCoreHandle *handle, XrayTunAdmissionCallback callback,
    XrayTunAdmissionRelease release, void *user_data, uint32_t timeout_ms,
    int32_t fail_open, XrayError **error);

/* ABI 1.23, no capability bit: which program a flow comes from, for a routing
 * rule's process. The flow is laid out as XrayTunFlow: ports host-endian,
 * addresses network byte order, IPv4 in the first 4 bytes. destination_port 0
 * with a zero address: the far end is not known (a SOCKS login does not say
 * it). */
typedef struct XrayProgramFlow {
  uint8_t protocol; /* TCP=6, UDP=17 */
  uint8_t address_family; /* 4 or 6 */
  uint16_t source_port; /* the program's own end */
  uint16_t destination_port;
  uint16_t reserved;
  uint8_t source_address[16];
  uint8_t destination_address[16];
} XrayProgramFlow;
/* Write the owner's names, one a line, into names (on Android its packages,
 * from ConnectivityManager.getConnectionOwnerUid) and return the bytes
 * written; 0 when the owner is not known. A return past names_len is read as
 * no answer. No terminating NUL is needed. */
typedef size_t (*XrayProgramCallback)(const XrayProgramFlow *flow, char *names,
    size_t names_len, void *user_data);
typedef void (*XrayProgramRelease)(void *user_data);

/* Register before config load. Where registered it is asked instead of the
 * system, on any platform, and only when a routing rule names a process.
 * Callbacks run concurrently on four process-wide workers of their own with a
 * bounded queue; a flow waits at most 1 second, then matches no process.
 * Ownership of user_data, release and the rules for both callbacks are those of
 * xray_core_set_tun_admission. To clear, pass NULL for
 * callback/release/user_data. */
XrayStatus xray_core_set_program_callback(
    XrayCoreHandle *handle, XrayProgramCallback callback,
    XrayProgramRelease release, void *user_data, XrayError **error);

/* ABI 1.21. Kind of a line handed to the log callback: Xray-core's log
 * severities, numbered as its Severity, and ACCESS for an access-log line. */
typedef enum XrayLogLevel {
  XRAY_LOG_LEVEL_ERROR = 1,
  XRAY_LOG_LEVEL_WARNING = 2,
  XRAY_LOG_LEVEL_INFO = 3,
  XRAY_LOG_LEVEL_DEBUG = 4,
  XRAY_LOG_LEVEL_ACCESS = 5
} XrayLogLevel;
typedef void (*XrayLogCallback)(
    int32_t level, const char *line, size_t line_len, void *user_data);
typedef void (*XrayLogRelease)(void *user_data);


/* Capability bits are additive within one ABI major. Preserve and ignore
 * unknown bits so a newer library remains usable through its older surface. */
typedef enum XrayFfiCapability {
  XRAY_FFI_CAPABILITY_CONFIG_WARNINGS = 1 << 0,
  XRAY_FFI_CAPABILITY_GEODATA_SEARCH = 1 << 1,
  XRAY_FFI_CAPABILITY_SOCKET_PROTECTION = 1 << 2,
  XRAY_FFI_CAPABILITY_STARTUP_PROBE = 1 << 3,
  XRAY_FFI_CAPABILITY_FILE_LOGGING = 1 << 4,
  XRAY_FFI_CAPABILITY_TUN_PACKET_IO = 1 << 5,
  XRAY_FFI_CAPABILITY_TUN_FD = 1 << 6,
  XRAY_FFI_CAPABILITY_TUN_BATCH_POLL = 1 << 7,
  XRAY_FFI_CAPABILITY_TUN_RUNTIME_PROFILES = 1 << 8,
  XRAY_FFI_CAPABILITY_DNS_BOOTSTRAP_POLICY = 1 << 9,
  XRAY_FFI_CAPABILITY_TUN_STATS = 1 << 10,
  XRAY_FFI_CAPABILITY_TUN_DIAGNOSTIC_EVENTS = 1 << 11,
  XRAY_FFI_CAPABILITY_OUTBOUND_SELECTION = 1 << 12,
  XRAY_FFI_CAPABILITY_OUTBOUND_HEALTH = 1 << 13,
  XRAY_FFI_CAPABILITY_CONNECTION_MANAGEMENT = 1 << 14,
  XRAY_FFI_CAPABILITY_ROUTING_POLICY_UPDATE = 1 << 15,
  XRAY_FFI_CAPABILITY_HYSTERIA2_OUTBOUND = 1 << 16,
  XRAY_FFI_CAPABILITY_WIREGUARD_OUTBOUND = 1 << 17,
  XRAY_FFI_CAPABILITY_PROFILE_IMPORT = 1 << 18,
  XRAY_FFI_CAPABILITY_TROJAN_OUTBOUND = 1 << 19,
  XRAY_FFI_CAPABILITY_SHADOWSOCKS2022_OUTBOUND = 1 << 20,
  XRAY_FFI_CAPABILITY_VMESS_OUTBOUND = 1 << 21,
  XRAY_FFI_CAPABILITY_OUTBOUND_PROBE = 1 << 22,
  XRAY_FFI_CAPABILITY_HYSTERIA_STREAM_LIMITS = 1 << 23,
  XRAY_FFI_CAPABILITY_TUN_ADMISSION = 1 << 24,
  XRAY_FFI_CAPABILITY_STARTUP_PROBE_PREFLIGHT = 1 << 25,
  XRAY_FFI_CAPABILITY_SOCKS_PROFILE_IMPORT = 1 << 26,
  XRAY_FFI_CAPABILITY_HTTP_PROFILE_IMPORT = 1 << 27,
  XRAY_FFI_CAPABILITY_OUTBOUND_PROBE_CANCEL = 1 << 28,
  XRAY_FFI_CAPABILITY_TUN_MTU = 1 << 29,
  XRAY_FFI_CAPABILITY_VLESS_PROFILE_IMPORT = 1 << 30
} XrayFfiCapability;

/* A C enum constant is an int, so capability bits from 31 on are 64-bit
 * macros instead. */
/* ABI 1.18: xray_core_set_runtime_worker_threads. */
#define XRAY_FFI_CAPABILITY_RUNTIME_WORKER_THREADS 0x80000000ULL
/* ABI 1.20: xray_core_network_changed. */
#define XRAY_FFI_CAPABILITY_NETWORK_CHANGE 0x100000000ULL
/* ABI 1.22: xray_core_serve_tunnel and xray_core_tunnel_traffic. */
#define XRAY_FFI_CAPABILITY_TUNNEL 0x200000000ULL

/* ABI 1.9. Outcome written by xray_core_probe_outbound_url through an int32_t.
 * Failure kinds mirror the outbound health snapshot's lastFailureKind. */
typedef enum XrayOutboundProbeFailureKind {
  XRAY_OUTBOUND_PROBE_FAILURE_NONE = 0,
  XRAY_OUTBOUND_PROBE_FAILURE_TIMEOUT = 1,
  XRAY_OUTBOUND_PROBE_FAILURE_TRANSPORT = 2,
  XRAY_OUTBOUND_PROBE_FAILURE_TLS = 3,
  XRAY_OUTBOUND_PROBE_FAILURE_IO = 4,
  XRAY_OUTBOUND_PROBE_FAILURE_MALFORMED_HTTP_RESPONSE = 5,
  XRAY_OUTBOUND_PROBE_FAILURE_HTTP_STATUS = 6
} XrayOutboundProbeFailureKind;

uint32_t xray_ffi_version_major(void);
uint32_t xray_ffi_version_minor(void);
uint64_t xray_ffi_capabilities(void);

/* ABI 1.5, PROFILE_IMPORT plus the selected outbound capability.
 * VLESS links require ABI 1.17, PROFILE_IMPORT and VLESS_PROFILE_IMPORT.
 * HTTP/HTTPS links require ABI 1.14, PROFILE_IMPORT and HTTP_PROFILE_IMPORT.
 * SOCKS links require ABI 1.13, PROFILE_IMPORT and SOCKS_PROFILE_IMPORT.
 * Offline, thread-safe and handle-free. UTF-8 request (<=256 KiB):
 * {"format":"vless"|"http"|"socks"|"trojan"|"shadowsocks2022"|"vmess"|"hysteria2"|"wireguard",
 *  "text":"...","name":"...",
 *  "dnsServers":["IP",...]}; name and dnsServers are optional.
 * Source text <=64 KiB. No network, file access, commands or VPN startup.
 * Result (<=256 KiB): {"schemaVersion":1,"name":"...","serverAddress":"...",
 * "configJSON":"..."}. The result contains credentials: caller owns/wipes it.
 * Size query: buffer=NULL, buffer_len=0; written excludes the trailing NUL.
 * Small buffer: BUFFER_TOO_SMALL, required length in written, buffer untouched.
 * Other errors: written=0, buffer untouched. Inputs/outputs must not overlap.
 * request_json is a readable byte span, not a NUL-terminated string. written
 * points to one writable size_t. error follows the ordinary initialized-slot
 * ownership contract. Input remains unchanged for the duration of each call. */
XrayStatus xray_profile_import_json(
    const uint8_t *request_json, size_t request_len,
    char *buffer, size_t buffer_len, size_t *written, XrayError **error);

/* ABI 1.23, no capability bit. Turns Clash rule sets into one geodata file,
 * whose entries a routing rule names as ext:<file>:<code>. Needs no core and no
 * network; blocks its thread for as long as it takes, and holds about three
 * times what the largest set is in the file. UTF-8 request (<=256 KiB):
 * {"out":"<path of the .dat>","report":"<path>",
 *  "setRoom":{"unpacked":<bytes>,"names":n,"ranges":n,"patterns":n},
 *  "fileRoom":{the same, for all sets together},
 *  "sets":[{"code":"<name>","behavior":"domain"|"ipcidr"|"classical",
 *           "format":"yaml"|"text"|"mrs","file":"<path>"},...]}
 * Names go into the entry <code>, address ranges into <code>-ip. The report is
 * {"sets":[{"code","names","ranges","patterns","skipped","rest":[lines no
 * entry can hold],"restDropped","resolve","error":null or why the set is not
 * in the file},...]}, in the request's order. Both files appear whole or not at
 * all; without one set that could be converted there is no .dat. Errors here:
 * INVALID_ARGUMENT for the request, RUNTIME_ERROR for a file that could not be
 * written. */
XrayStatus xray_sets_convert(
    const uint8_t *request_json, size_t request_len, XrayError **error);

XrayCoreHandle *xray_core_new(XrayError **error);
/* ABI 1.10. Host resource policy, independent of Xray JSON and TUN profiles.
 * Set before config load. Per Hysteria outbound: TCP 1..1024, UDP 1..128;
 * defaults 1024/128. A UDP session past its limit closes the least recently
 * active one. All inbounds share these limits. Invalid calls change nothing.
 * Lifecycle call: do not race any other handle call. */
XrayStatus xray_core_set_hysteria_stream_limits(
    XrayCoreHandle *handle, uint32_t max_tcp_streams,
    uint32_t max_udp_sessions, XrayError **error);
/* ABI 1.16, TUN_MTU. MTU of the host's TUN interface, 1280..=9000, default
 * 1500 on every profile. Set before config load and give the interface the
 * same value; without TUN_MTU keep the interface at 1500. Invalid calls change
 * nothing. A tun inbound's JSON settings.mtu is not used.
 * Lifecycle call: do not race any other handle call. */
XrayStatus xray_core_set_tun_mtu(
    XrayCoreHandle *handle, uint32_t mtu, XrayError **error);
/* ABI 1.18, RUNTIME_WORKER_THREADS. Worker threads of the handle's Tokio
 * runtime, 1..=64, or 0 for the default, whatever the TUN runtime profile:
 * one on iOS, the available parallelism within 1..=6 elsewhere. Set before
 * config load. Invalid calls change nothing. A library whose cores share the
 * process's one runtime leaves the bit out and refuses the call.
 * Lifecycle call: do not race any other handle call. */
XrayStatus xray_core_set_runtime_worker_threads(
    XrayCoreHandle *handle, uint32_t worker_threads, XrayError **error);
/* Searches dir first, then the process default geodata directories. */
XrayStatus xray_core_set_geodata_search_dir(
    XrayCoreHandle *handle,
    const char *dir,
    XrayError **error);
/* Searches only dir; missing referenced assets fail config loading. */
XrayStatus xray_core_set_geodata_search_dir_exclusive(
    XrayCoreHandle *handle,
    const char *dir,
    XrayError **error);
/* A handle accepts exactly one successful full-config load. Create a new
 * handle to replace the full configuration; routing policy alone has the
 * scoped live-update call below. */
XrayStatus xray_core_load_config_json(
    XrayCoreHandle *handle,
    const char *json,
    XrayError **error);
/* Copies diagnostics from the most recent successful config load. `written`
 * receives the UTF-8 byte length excluding the trailing NUL. Pass NULL/0 as
 * buffer/buffer_len to query the required length. */
XrayStatus xray_core_config_warnings(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_start(XrayCoreHandle *handle, XrayError **error);
XrayStatus xray_core_stop(XrayCoreHandle *handle, XrayError **error);
/* Selector overrides affect new flows only and may be changed while running. */
XrayStatus xray_core_set_outbound_selector_override(
    XrayCoreHandle *handle,
    const char *group_tag,
    const char *outbound_tag,
    XrayError **error);
XrayStatus xray_core_clear_outbound_selector_override(
    XrayCoreHandle *handle,
    const char *group_tag,
    XrayError **error);
/* Replaces routing rules and compiled geodata matchers for new flows. `json`
 * must contain exactly one top-level routing object. Balancer topology remains
 * immutable; create a new core handle to change it. */
XrayStatus xray_core_replace_routing_policy_json(
    XrayCoreHandle *handle,
    const char *json,
    XrayError **error);
/* Snapshot documents use schemaVersion 1. `written` excludes the trailing NUL;
 * pass NULL/0 as buffer/buffer_len to query the required UTF-8 byte length. */
XrayStatus xray_core_outbound_selection_snapshot_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_routing_policy_snapshot_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_outbound_health_snapshot_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_connection_snapshot_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_outbound_accounting_snapshot_json(
    const XrayCoreHandle *handle,
    char *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
XrayStatus xray_core_close_connection(
    XrayCoreHandle *handle,
    uint64_t connection_id,
    XrayError **error);
/* ABI 1.23, no capability bit. Requests cancellation of every connection that
 * went by balancer tag, the one its rule names or one further on: what makes a
 * choice in a balancer hold for the connections there are. closed is required
 * and receives how many were asked. An unknown tag: INVALID_ARGUMENT. A shared
 * call like xray_core_close_connection. */
XrayStatus xray_core_close_balancer_connections(
    XrayCoreHandle *handle,
    const char *tag,
    uint64_t *closed,
    XrayError **error);
/* ABI 1.24, no capability bit. Requests cancellation of every connection that
 * the routing rules of now lead another way than it went, by another first
 * balancer or, where there is none, to another outbound: what makes
 * xray_core_replace_routing_policy_json hold for the connections there are. No
 * name is looked up; a connection whose way goes by the address of a name that
 * was never looked up stays only if every address leads the way it went.
 * closed is required and receives how many were asked. A shared call like
 * xray_core_close_connection. */
XrayStatus xray_core_close_rerouted_connections(
    XrayCoreHandle *handle,
    uint64_t *closed,
    XrayError **error);
/* ABI 1.23, no capability bit. Asks every member of balancer tag, one with
 * members in the config, whether it answers and how fast, four at a time on a
 * phone and ten elsewhere, and blocks until all have answered or had their
 * time. The answers stand in xray_core_outbound_selection_snapshot_json as
 * they come, and a balancer that chooses by answers goes by them. No such
 * balancer: INVALID_ARGUMENT. Not running, or ended by
 * xray_core_cancel_inflight_outbound_probes or
 * xray_core_cancel_outbound_probes: RUNTIME_ERROR. Concurrent with
 * data-path/snapshot calls, but not lifecycle/free; never call it from the
 * socket-protect callback. */
XrayStatus xray_core_check_balancer(
    XrayCoreHandle *handle,
    const char *tag,
    XrayError **error);
/* ABI 1.6. Queue fresh protected WireGuard carrier sockets after an OS network
 * change. Retains sessions, pending packets, endpoints and inner flows; no DNS
 * refresh. accepted is required and counts coalesced requests, not completed
 * socket replacements. Bind/protection failure closes the affected client. Concurrent
 * with data-path calls, but not lifecycle/free calls. Lazy clients stay lazy. */
XrayStatus xray_core_rebind_wireguard(
    XrayCoreHandle *handle,
    uint64_t *accepted,
    XrayError **error);
/* ABI 1.7. Queue a fresh protected Hysteria carrier socket after an OS network
 * change. Retains current endpoints, QUIC connection and inner flows; no DNS
 * refresh. accepted is required and counts accepted requests, not completed
 * path validation. Bind/protection failure closes the affected client.
 * Concurrent with data-path calls, but not lifecycle/free. Lazy clients stay lazy.
 * The same call moves every other live QUIC carrier (XHTTP, MASQUE and XDRIVE
 * storages over HTTP/3) to a fresh protected socket and counts them too; one
 * that fails to bind keeps its current socket. An mKCP connection on its own
 * UDP socket cannot move and is counted as well: it fails, its flows with it,
 * at once if its source address changed and otherwise unless its peer is heard
 * within seconds of the call. */
XrayStatus xray_core_rebind_hysteria(
    XrayCoreHandle *handle,
    uint64_t *accepted,
    XrayError **error);
/* ABI 1.21, CONNECTION_MANAGEMENT. Reset the network after the device moved to
 * another one: let go of the connections kept for later flows (HTTP/2 of gRPC
 * and XHTTP, an HTTP proxy's shared HTTP/2, Mux.Cool parents, VLESS testpre),
 * so no later flow rides one dialed before the call; forget the core's DNS
 * cache answers (FakeDNS mappings are kept); rebind QUIC and WireGuard
 * carriers as xray_core_rebind_hysteria and xray_core_rebind_wireguard do
 * (XHTTP over HTTP/3 is moved, not dropped); then ask every relayed flow to
 * close, so its application dials again at once. Listeners and the core's
 * state are kept. closed is required and counts the flows asked to close; a
 * flow already asked by an earlier reset or close is not counted again.
 * Nonblocking; harmless when repeated, before start or after stop. Concurrent
 * with data-path calls, but not lifecycle/free. */
XrayStatus xray_core_reset_network(
    XrayCoreHandle *handle,
    uint64_t *closed,
    XrayError **error);
/* ABI 1.20, NETWORK_CHANGE. The OS network changed, Wi-Fi to cellular or back:
 * the one call a host makes for the event. Nothing the core keeps of the old
 * network serves a new flow.
 * - Connections kept between flows are retired: Mux.Cool and XUDP, gRPC, XHTTP
 *   over HTTP/1.1 and HTTP/2, an HTTP outbound's shared HTTP/2 connection,
 *   MASQUE tunnels over HTTP/2, an XDRIVE storage's HTTP/1.1 and HTTP/2
 *   connections, DNS over TCP and TLS. One carrying no flow is closed, as are
 *   the VLESS testpre connections opened ahead; one carrying flows keeps them
 *   until they end or fail and then closes. No flow is closed by the call.
 * - Cached DNS answers are dropped, failures and serveStale answers included,
 *   and the kept DNS-over-HTTPS and DNS-over-QUIC connections with them.
 *   FakeDNS mappings stay.
 * - What can move is moved, as by xray_core_rebind_wireguard and
 *   xray_core_rebind_hysteria: wireguard_accepted and quic_accepted, both
 *   required, receive the counts those calls return. Calling them as well is
 *   not needed.
 * Nonblocking and safe to repeat for every path update. XRAY_STATUS_OK with
 * zero counts when no config is loaded, when nothing is live, and after stop.
 * The call does not wait for the new network or start a connection.
 * Concurrent with data-path calls, but not lifecycle/free. */
XrayStatus xray_core_network_changed(
    XrayCoreHandle *handle,
    uint64_t *wireguard_accepted,
    uint64_t *quic_accepted,
    XrayError **error);
/* ABI 1.9, OUTBOUND_PROBE. Nonblocking, shared teardown preparation. Cancels
 * current AND future probes on a running core. ABI 1.12 also cancels preflight
 * startup probes before start; no-op when unloaded. Legacy start is unaffected.
 * Then drain shared calls before exclusive stop/load/free. A new handle with loaded config
 * resets the latch. Normal traffic and health state are unaffected. */
XrayStatus xray_core_cancel_outbound_probes(
    XrayCoreHandle *handle,
    XrayError **error);
/* ABI 1.15, OUTBOUND_PROBE_CANCEL. Nonblocking shared call that cancels the
 * probes already running on this core; later probes run normally. A cancelled
 * probe returns RUNTIME_ERROR with zero outputs and no health failure; a probe
 * starting concurrently may complete. No-op when unloaded or idle. Not a
 * teardown step: preflights and the cancel_outbound_probes latch are unaffected. */
XrayStatus xray_core_cancel_inflight_outbound_probes(
    XrayCoreHandle *handle,
    XrayError **error);
/* ABI 1.9, OUTBOUND_PROBE. Blocks for at most timeout_ms (1..=60000) while one
 * HTTP(S) GET (URL rules as the startup probe) goes through a leaf outbound of a
 * running core, bypassing routing and selectors; a NULL/empty outbound_tag uses
 * the default outbound. delay_ms, failure_kind and http_status are required and
 * zeroed on entry. OK means the probe ran: failure_kind NONE with delay_ms for
 * a 2xx/3xx status line, else a failure kind; http_status is set only for
 * HTTP_STATUS. Bad URL/timeout/tag: INVALID_ARGUMENT, no network. Loaded but
 * not running or cancelled: RUNTIME_ERROR. No health/selector/accounting side effects.
 * Concurrent with data-path/snapshot calls, but not lifecycle/free; never call
 * it from the socket-protect callback. */
XrayStatus xray_core_probe_outbound_url(
    XrayCoreHandle *handle,
    const char *url,
    uint64_t timeout_ms,
    const char *outbound_tag,
    uint64_t *delay_ms,
    int32_t *failure_kind,
    uint16_t *http_status,
    XrayError **error);
XrayStatus xray_core_set_socket_protect_callback(
    XrayCoreHandle *handle,
    XraySocketProtectCallback callback,
    void *user_data,
    XrayError **error);
/* Set before config load. Since ABI 1.21 the files hold what the config's
 * `log` object asks for: error-log lines from its loglevel (default warning)
 * up, and access lines only when its access names a log, whose path is not
 * opened; a file that would get no line is not created. Each file is capped
 * at 1 MiB, then moved to <name>.1, replacing the previous one. */
XrayStatus xray_core_set_file_logging(
    XrayCoreHandle *handle,
    const char *log_dir,
    int32_t enabled,
    XrayError **error);
/* ABI 1.21, no capability bit: check the minor. Register before config load;
 * lines then go to callback and no log file is opened. The config's `log`
 * object filters them as it filters the files. callback runs on the core's
 * log thread, one line at a time and in order, never on a data-path thread;
 * a log 4096 lines behind drops new lines rather than wait. line is UTF-8 on
 * one line, control characters escaped, NUL-terminated and borrowed for the
 * call; line_len excludes the NUL. A line shows a destination by its port
 * only, as <redacted-ip>:443 or <redacted-domain>:443. On success ownership transfers: release runs exactly once
 * after the last line, possibly after core_free and on any thread, and
 * replacing or clearing a registration releases the previous one. On failure
 * ownership stays with the caller. release is mandatory for a non-null
 * callback; to clear, pass NULL for callback/release/user_data. Both must
 * return promptly, never unwind, and never call core lifecycle methods.
 * xray_core_free (and a config load that fails) can block its caller until
 * the log thread has handed over every queued line, up to 4096 calls of
 * callback, and ended. So callback must never wait for a thread that may be
 * inside a call on this handle: no synchronous dispatch to the thread that
 * frees the core (DispatchQueue.main.sync while main calls xray_core_free
 * deadlocks), no lock that thread may hold. Copy the line (it is borrowed),
 * hand the copy on asynchronously and return.
 * Lifecycle call: do not race any other handle call. */
XrayStatus xray_core_set_log_callback(
    XrayCoreHandle *handle, XrayLogCallback callback,
    XrayLogRelease release, void *user_data, XrayError **error);
XrayStatus xray_core_set_startup_probe(
    XrayCoreHandle *handle,
    const char *url,
    uint64_t timeout_ms,
    const char *outbound_tag,
    XrayError **error);
/* ABI 1.12, STARTUP_PROBE_PREFLIGHT. Runs the configured probe before start,
 * preserving the original config and DNS policy without starting listeners or
 * TUN I/O. No configured probe is a no-op. Does not consume the probe; start
 * still runs it. Shared call, cancelled by xray_core_cancel_outbound_probes;
 * drain before stop/free. Requires a loaded, not-yet-started core. */
XrayStatus xray_core_preflight_startup_probe(
    XrayCoreHandle *handle,
    XrayError **error);
/* Reconfiguring the same numeric fd transfers packet format and close policy
 * without closing it. Replacing it with a different fd closes the old fd when
 * its previous policy was XRAY_TUN_FD_CLOSE_POLICY_OWNED. */
XrayStatus xray_core_set_tun_fd(
    XrayCoreHandle *handle,
    int32_t fd,
    int32_t packet_format,
    int32_t close_policy,
    XrayError **error);
/* ABI 1.22, TUNNEL. The config's tun inbound serves the system's tunnel behind
 * fd: the programs' connections and datagrams are carried like what comes to a
 * proxy's port, with no proxy in between. Call it with the config loaded, the
 * first time before start; an fd of -1 says there that a tunnel will come.
 * Each later call, also while the core runs, puts another tunnel in the place
 * of the one before, whose connections end. The core works on a duplicate of
 * fd and closes it when it stops or takes the next tunnel; fd stays the
 * caller's to close, and is made not to block. packet_format is an
 * XrayTunFdPacketFormat, mtu the interface's, 1280 to 65535. A callback of
 * xray_core_set_tun_admission is asked about each connection and each flow of
 * datagrams. Does not go with xray_core_set_tun_fd. A lifecycle call: not to
 * race the handle's others. */
XrayStatus xray_core_serve_tunnel(
    XrayCoreHandle *handle,
    int32_t fd,
    int32_t packet_format,
    uint32_t mtu,
    XrayError **error);

/* ABI 1.22, TUNNEL. What the last tunnel of xray_core_serve_tunnel has carried
 * so far: the packets the programs sent, their bytes with the headers, and the
 * bytes the programs were sent. 0 when there was no tunnel yet. Any of the
 * three may be null. Not to race the handle's lifecycle calls. */
XrayStatus xray_core_tunnel_traffic(
    XrayCoreHandle *handle,
    uint64_t *packets,
    uint64_t *sent,
    uint64_t *received,
    XrayError **error);
XrayStatus xray_core_set_tun_collect_tcp_timings(
    XrayCoreHandle *handle,
    int32_t collect_tcp_timings,
    XrayError **error);
XrayStatus xray_core_set_tun_runtime_profile(
    XrayCoreHandle *handle,
    int32_t profile,
    XrayError **error);
/* Defaults to XRAY_DNS_BOOTSTRAP_MODE_SYSTEM. Set before config load; tunnel
 * integrations may select STATIC_ONLY after completing host-side bootstrap. */
XrayStatus xray_core_set_dns_bootstrap_mode(
    XrayCoreHandle *handle,
    int32_t mode,
    XrayError **error);
void xray_core_free(XrayCoreHandle *handle);

XrayStatus xray_error_code(const XrayError *error);
const char *xray_error_message(const XrayError *error);
void xray_error_free(XrayError *error);

XrayStatus xray_tun_push_packet(
    XrayCoreHandle *handle,
    const uint8_t *data,
    size_t len,
    XrayError **error);
/* On XRAY_STATUS_BUFFER_TOO_SMALL, *written receives the required packet
 * length and the packet is retained for the next xray_tun_poll_packet call. */
XrayStatus xray_tun_poll_packet(
    XrayCoreHandle *handle,
    uint8_t *buffer,
    size_t buffer_len,
    size_t *written,
    XrayError **error);
/* Blocks up to wait_ms for the first packet (0 polls without waiting), then
 * drains ready packets back-to-back into buffer; packet_lengths[i] receives
 * each length and *packet_count the number written. At most
 * min(max_packets, buffer_len / mtu) packets are returned per call.
 * May be called concurrently with xray_tun_push_packet / xray_tun_poll_packet
 * / xray_tun_stats on the same handle, but never concurrently with lifecycle
 * calls (load_config / start / stop / set_* / free). */
XrayStatus xray_tun_poll_packets(
    XrayCoreHandle *handle,
    uint8_t *buffer,
    size_t buffer_len,
    size_t *packet_lengths,
    size_t max_packets,
    size_t *packet_count,
    uint32_t wait_ms,
    XrayError **error);
XrayStatus xray_tun_poll_tcp_slow_flow_event(
    XrayCoreHandle *handle,
    XrayTcpSlowFlowEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    XrayError **error);
XrayStatus xray_tun_poll_tcp_flow_summary_event(
    XrayCoreHandle *handle,
    XrayTcpFlowSummaryEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    char *outbound_tag_buffer,
    size_t outbound_tag_buffer_len,
    size_t *outbound_tag_written,
    XrayError **error);
XrayStatus xray_tun_poll_tcp_remote_write_slow_event(
    XrayCoreHandle *handle,
    XrayTcpRemoteWriteSlowEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    char *outbound_tag_buffer,
    size_t outbound_tag_buffer_len,
    size_t *outbound_tag_written,
    XrayError **error);
XrayStatus xray_tun_poll_tcp_open_error_event(
    XrayCoreHandle *handle,
    XrayTcpOpenErrorEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    char *outbound_tag_buffer,
    size_t outbound_tag_buffer_len,
    size_t *outbound_tag_written,
    char *error_message_buffer,
    size_t error_message_buffer_len,
    size_t *error_message_written,
    XrayError **error);
XrayStatus xray_tun_poll_udp_slow_flow_event(
    XrayCoreHandle *handle,
    XrayUdpSlowFlowEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    XrayError **error);
XrayStatus xray_tun_poll_udp_response_gap_event(
    XrayCoreHandle *handle,
    XrayUdpResponseGapEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    XrayError **error);
XrayStatus xray_tun_poll_udp_quic_blocked_event(
    XrayCoreHandle *handle,
    XrayUdpQuicBlockedEvent *event,
    char *target_buffer,
    size_t target_buffer_len,
    size_t *target_written,
    XrayError **error);
/* Writes at most min(stats->struct_size, sizeof(XrayTunStats)) bytes. */
XrayStatus xray_tun_stats(
    XrayCoreHandle *handle,
    XrayTunStats *stats,
    XrayError **error);

#ifdef __cplusplus
}
#endif

#endif
