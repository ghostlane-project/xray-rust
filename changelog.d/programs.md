- A routing rule's `process` works on Linux and macOS too, and on Android
  through a callback of the app (`xray_core_set_program_callback`, ABI 1.23),
  for SOCKS logins that name the program and for the system's tunnel. Ours
  besides Xray-core's three forms: `name:`, `regexp:` and `path-regexp:`, which
  ignore case on every system.
