- This fork stands on the original project's 0.12.0 and its `main` of
  2026-12-26 (`0d3f94cb`). Where both had built the same thing, the original's
  is kept: the retiring of pooled connections on a network change, the packed
  site lists, the TUN, the browser cipher lists and the relay's futures. The
  fork keeps one byte budget over every relay and HTTP/2 receive window of the
  process, its REALITY hello fallback, its log callback and the C functions
  its hosts call.
- A free relay buffer that no relay takes for five to ten seconds leaves the
  process, as the original's do; the fork's pool kept up to 8 MiB of them for
  good on a desktop. On unix one of 64 KiB or more is a mapping of its own, so
  its memory goes at once whatever the allocator keeps.
  `xray_core_rs::relay_buffers_mapped()` counts those.
- The build never links an AWS-LC installed on the build machine. From 0.47
  aws-lc-sys looks for one, and would have left out this repository's fix for
  the kernels of Android 6 and 7.
- Two fixes on top of the original's code. Shadowsocks with an AEAD
  method (`aes-128-gcm`, `chacha20-ietf-poly1305` and the like): a record of
  one or two bytes ended the connection when a read took its sealed length and
  not its payload, and a server that cuts 32 KiB at the largest record sends
  such a record each time. A relay buffer and a WireGuard ring that are boxed
  slices (all of them on Windows, the smaller ones on unix) took four times
  their bytes: the element type was left to the compiler, which chose `i32`.
- A DNS outbound's `forward` rule reaches an outbound that dials through
  another one (`dialerProxy`, `proxySettings`) over UDP too; it answered
  SERVFAIL. The servers of `rewriteFallbacks` are asked through the DNS
  outbound's own `sockopt`.
