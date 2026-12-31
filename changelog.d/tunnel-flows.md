- WireGuard, AmneziaWG and MASQUE outbounds carry thousands of connections at
  once. A tunnel took 32 to 128 TCP flows and 512 UDP ones, and the next
  waited and was refused. Its flows now share one memory, 9 MiB on a phone and
  64 MiB on a computer, of which an idle one holds little more than a
  kilobyte, and there may be 1,024 (`LowMemory`), 2,048 (`Mobile`) or 16,384
  (`Desktop`) of each kind. One whose application stops reading never takes
  what the others need.
- A connection through such a tunnel keeps its speed over a distance.
  Its receive window was fixed at 256 KiB on a phone, 21 Mbit/s at 100 ms, and
  1 MiB on a computer. It now grows with what the application reads, up to
  4 MiB and 8 MiB, and uploads send at the rate at which data arrives (BBR)
  and find losses by time (RACK, RFC 8985): over a line with a round trip of
  100 ms that loses 1 % of the packets an upload went from next to nothing to
  about 80 Mbit/s.
- `xray-wireguard`: `FlowLimits` bounds the memory of all flows, not the
  buffers of each. `with_tcp`, `with_udp` and `with_memory` change a profile's
  limits and `window` and `memory` read them; `new`, `tcp_buffer` and their
  bounds are gone.
