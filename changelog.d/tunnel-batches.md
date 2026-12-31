- WireGuard and AmneziaWG outbounds hand the system many messages at a time.
  On Linux and Android up to 64 messages of one size leave in one call and all
  that have come are read in one, where each was a call of its own; other
  systems keep that. Messages are encrypted and decrypted where they lie. On a
  Linux host with one processor thread for the client, a download went from
  0.95 to 2 Gbit/s and more and an upload from 1.2 to 3.7, for a fifth of the
  processor time a gigabyte or less
  ([figures](docs/benchmarks.md#wireguard-amneziawg-and-masque-beside-other-clients-2026-12-31)).
  The messages themselves, their order and their timers are as before.
- [`xray-gotatun` 0.9.102](docs/vendored-forks.md) seals and opens messages in
  a buffer of the caller's.
