- A download that moves fast but arrives in small pieces, as the streams of one
  QUIC connection do when several of them load at once, gathers 64 KiB, for a
  millisecond at most, before it writes to the program. Each piece had been a
  segment of its own since the program's connection sends without waiting. On
  Linux it gathers 32 KiB, and the system makes whole segments of what it is
  given (`TCP_CORK`).
