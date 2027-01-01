- Hysteria 2 and TUIC through a TURN relay over UDP: the datagrams that wait are
  read in one call, up to 32 of them, into the buffers they are handed over in.
  It was a call for each, and a copy.
