- WebSocket: an upload is masked while it is copied into its frame, 32 bytes at
  a time where the processor has AVX2. It was copied first and masked in a
  second pass, 16 bytes at a time. An upload takes 3% less processor time.
