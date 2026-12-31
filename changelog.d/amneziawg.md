- AmneziaWG. A `wireguard` outbound takes an `amnezia` object: junk and
  signature packets before the handshake (`jc`, `jmin`, `jmax`, `i1`..`i5`),
  padding before the four kinds of messages (`s1`..`s4`) and message types of
  their own, as numbers or ranges (`h1`..`h4`). Without the object, or with an
  empty one, nothing changes on the wire. The message types and paddings
  cannot be used with `reserved`.
