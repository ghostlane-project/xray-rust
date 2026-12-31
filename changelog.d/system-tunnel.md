- The system's tunnel is served without a proxy in between. The new crate
  `ghostlane-tunnel` turns the packets of an interface into connections and
  datagrams, and `Core::serve_tunnels` hands them to the `tun` inbound: a
  connection's bytes are read out of the packets they came in, and what the
  server sends is written out of the buffer it was read into, in segments as
  large as the system takes. `ghostlane-engine` takes an interface of Linux by
  its name (`tunnel` in the session file), with no right of its own, whenever
  it is there. The small TCP is written after the one of Xray-core's
  `proxy/tun`.
