- `xray_core_free` waits for the calls into the host's socket-protect
  callback that are under way, and none starts after it. Freeing a handle
  did not end every task that could dial: a stale DNS answer, for one, is
  refreshed by a detached task, and on a library built with the
  `shared-runtime` feature that task outlives the handle. It could call a
  callback the host had let go of, which on Android is a JNA object already
  collected: a rare crash as the VPN stopped. A socket such a task opens is
  now refused.
