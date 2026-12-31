### Changed

- An upload hands its carrier as much at a time as fills whole TLS records
  (WebSocket) or whole messages (gRPC). A buffer of 128 KiB used to end in a
  record of 14 bytes and in a message of 136, each of them a read and a write of
  its own at the server. A WebSocket upload is 3 to 5% faster, a gRPC one 5%.
