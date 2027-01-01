- TUIC's receive windows grow with the distance, as quic-go's do: to 6 MiB for
  a stream and 15 MiB for a connection, on a phone to 4 and 8 MiB. They stayed
  at 2 and 3 MiB, and a download from a server 40 ms away got 170 Mbit/s of a
  line of 300 that loses a packet now and then. `quicParams` bounds them.
