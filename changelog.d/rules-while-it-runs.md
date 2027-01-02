- New routing rules hold for the connections there are.
  `xray_core_close_rerouted_connections` (ABI 1.24) closes the TCP and UDP
  connections that the rules of now lead another way than they went, by another
  balancer or to another outbound, and leaves the others open.
- What the members of a balancer answered says the time of the round trip
  (`roundTripMs`) beside the whole time, which counts the opening of a
  connection too. Balancers still choose by the whole.
