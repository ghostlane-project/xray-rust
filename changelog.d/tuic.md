- A `tuic` outbound and transport: TUIC version 5 over one QUIC connection
  for every flow, TCP and UDP (native and quic relay modes, full cone,
  fragments), BBR, Cubic or NewReno, optional early data that is sent again
  when a server refuses it, and Hysteria's UDP masks. Without an `alpn` it
  reaches servers that name `h3` and servers that name no protocol.
