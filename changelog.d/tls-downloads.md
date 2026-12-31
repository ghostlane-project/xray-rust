- TLS downloads: a record is opened where it was received and copied once, to
  where its reader wants it, instead of twice. One read of the socket brings
  four full records on a desktop and two on a phone, also for HTTP/2 and
  WebSocket, whose frames are read a few bytes at a time. A connection holds no
  receive buffer while it waits.
