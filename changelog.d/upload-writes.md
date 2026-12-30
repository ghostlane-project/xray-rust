- What an application sends over VMess and Shadowsocks goes out with its write
  and no longer waits up to 2 ms for the relay's flush: a small request over
  these lines is answered that much sooner.
- WebSocket: a write is one frame of any length, as gorilla/websocket's own
  `WriteMessage` makes it, so the server reads whole TLS records. An upload
  over gRPC is cut to what the window has room for and no longer compared
  with itself while it waits.
