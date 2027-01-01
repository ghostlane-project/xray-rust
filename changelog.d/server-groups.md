- Groups of servers: a balancer with `members` names outbounds and other
  balancers in an order of its own, and its flows go by the member the
  application chose (`select`), the one that answers soonest (`fastest`), the
  first that answers (`firstAlive`), one for each site (`bySite`) or each in
  turn (`inTurn`). Members are asked only while flows go by the group, and one
  that fails is left within seconds.
- ABI 1.23: `xray_core_check_balancer` has every member of a group asked now,
  `xray_core_close_balancer_connections` closes the connections that went by
  a balancer, the selection snapshot says what each group goes by and what its
  members answered, and the connection snapshot by which rule and balancers
  each connection went, its bytes, and the last 200 that ended.
- `ghostlane-engine` takes commands on stdin, one JSON object a line, and
  answers each with a `reply` event: the groups, a choice, a question to all
  members, the connections, and closing them.
