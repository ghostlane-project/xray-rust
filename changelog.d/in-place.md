- What an application uploads over TLS 1.3 (Trojan, VLESS without Vision,
  HTTPUpgrade) is encrypted in the buffer it was read into, and a WebSocket
  frame where it was built. Both were copied into a buffer of its own for each
  record.
