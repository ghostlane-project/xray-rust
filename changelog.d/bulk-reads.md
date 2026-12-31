- On Linux a fast download wakes the core for tens of kilobytes at a time.
  Once a server's socket brings more than about 260 Mbit/s, `SO_RCVLOWAT` asks
  it for what arrives in a quarter to half of a millisecond, 16 to 256 KiB,
  where every few packets woke it. What a server leaves below that when it
  pauses is read a millisecond or two later, and the mark then rests. The
  relay's kernel path does the same.
