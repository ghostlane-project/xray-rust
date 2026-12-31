- VMess and Shadowsocks: a stream that waits holds no room to read or write
  records in. It kept both from its first records on, 4 KiB between them after
  a TLS handshake inside. 500 quiet connections over VMess hold 2.4 MiB instead
  of 4.9.
