- The system's tunnel is served without a proxy in between. The new crate
  `ghostlane-tunnel` turns the packets of an interface into connections and
  datagrams, and `Core::serve_tunnels` hands them to the `tun` inbound: a
  connection's bytes are read out of the packets they came in, and what the
  server sends is written out of the buffer it was read into, in segments as
  large as the system takes. The small TCP is written after the one of
  Xray-core's `proxy/tun`.
- `ghostlane-engine` takes the interface that the session file names (`tunnel`)
  whenever it is there, with no right of its own: by its name on Linux and
  Windows, and on a Mac from a socket of its maker, which hands over the
  descriptor. `ghostlane-engine interface` makes the interface on Windows,
  where one goes with who made it.
- The library serves the phones' tunnel: `xray_core_serve_tunnel` takes its
  descriptor, before the start and while the core runs,
  `xray_core_tunnel_traffic` reads what it carried, and the callback of
  `xray_core_set_tun_admission` is asked about each new flow (ABI 1.22).
