- Everywhere but on Windows, what an application uploads over TCP leaves in full
  packets: VLESS without Vision, Trojan and AnyTLS, also through WebSocket,
  HTTPUpgrade and gRPC. Every write of 128 KiB had left a third packet of a few
  hundred bytes behind two of 64 KiB, which the server acknowledged by itself.
