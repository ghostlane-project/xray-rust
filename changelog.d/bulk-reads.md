- On Linux a fast download wakes the core for tens of kilobytes at a time.
  Once a server's socket brings more than about 260 Mbit/s, `SO_RCVLOWAT` asks
  it for what arrives in a quarter to half of a millisecond, 16 to 256 KiB,
  where every few packets woke it. What a server leaves below that when it
  pauses is read a millisecond or two later, and the mark then rests. The
  relay's kernel path does the same.
- On Linux a server on the same machine or in the same room is read at the pace
  it writes. A faster reader found the socket empty after every record, and the
  server's system then sent each of them by itself: a download was half as fast
  and cost both twice the work.
- On Linux the window for a server nearby is 208 KiB, and 64 KiB behind a
  WebSocket, whose server writes 4 KiB at a time, until it is one of a few
  downloads. Where the kernel moves the bytes (Vision) it is the system's.
  With the megabytes that the system would give it, a server with many
  downloads writes for one until its queue is full, and a small page waits
  for the turn of each.
