- What an application sends over VMess and Shadowsocks goes out with its write
  and no longer waits up to 2 ms for the relay's flush: a small request over
  these lines is answered that much sooner.
- WebSocket: a write is one frame of any length, as gorilla/websocket's own
  `WriteMessage` makes it, so the server reads whole TLS records.
- gRPC and XHTTP over HTTP/2: what an application uploads goes out up to nine
  DATA frames a write (three on a phone), where every frame of 16 KiB was a
  write of its own. A gRPC message is one frame and one TLS record, and an
  upload that waits for the window is no longer compared with itself.
