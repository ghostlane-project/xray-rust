- gRPC and XHTTP over HTTP/2: what a DATA frame brought is copied once, into
  the relay's buffer, where gRPC copied it three times and XHTTP handed it from
  one task to another first.
- An application that stops reading while its server sends small messages no
  longer makes the HTTP/2 library end the connection it shares with others:
  small DATA frames that wait are put together.
