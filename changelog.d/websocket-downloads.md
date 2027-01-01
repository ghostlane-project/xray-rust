- WebSocket: a downloaded payload is read straight into the relay's buffer as
  it arrives, where it was copied four times and handed on once its frame was
  whole. A connection holds half a kilobyte for reading instead of 16 KiB, and
  a frame may be of any length.
