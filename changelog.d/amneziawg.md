- AmneziaWG. A `wireguard` outbound takes an `amnezia` object: junk and
  signature packets before the handshake (`jc`, `jmin`, `jmax`, `i1`..`i5`),
  padding before the four kinds of messages (`s1`..`s4`) and message types of
  their own, as numbers or ranges (`h1`..`h4`). Without the object, or with an
  empty one, nothing changes on the wire. The message types and paddings
  cannot be used with `reserved`.
- AmneziaWG 3.1: header protection, zero bytes of a random count inside
  transport messages, random trailers, no cookie replies, and the timers as
  ranges (`headerProtectionKey`, `contentPaddingAddition`, `randomTrailers`,
  `disableCookies`, `rekeyAfterTime` and the others of the reference).
