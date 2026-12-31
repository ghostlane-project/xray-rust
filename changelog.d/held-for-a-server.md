- What a server sends without end is not kept: a QUIC client gives up the TLS
  messages that come after the handshake one by one, and a WebSocket client
  that cannot write answers the last ping alone. A WebSocket upload that waits
  goes on also when the download wrote in between.
