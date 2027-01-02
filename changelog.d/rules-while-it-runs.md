- New routing rules hold for the connections there are.
  `xray_core_close_rerouted_connections` (ABI 1.24) closes the TCP and UDP
  connections that the rules of now lead another way than they went, by another
  balancer or to another outbound, and leaves the others open. Where that goes
  by the address of a name that was never looked up, a connection stays only if
  every address leads the way it went: one that a rule by its name sent past
  the tunnel does not stay there because another rule may fit.
- What is left of a UDP flow that the host closed goes by the name it began
  with. Only the first datagrams of a QUIC connection say the name of a site.
  The next one of a closed connection was routed by its bare address, and could
  go past the tunnel.
- `ghostlane-engine` takes new rules while it runs: the command `rules` names a
  file with the session's `routing`. The engine reads it beside its other work
  and closes the connections that the rules lead another way.
- What the members of a balancer answered says the time of the round trip
  (`roundTripMs`) beside the whole time, which counts the opening of a
  connection too. Balancers still choose by the whole.
