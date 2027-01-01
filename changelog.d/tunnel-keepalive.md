- WireGuard: a persistent keepalive begins anew after a server was away for
  longer than a minute and a half. It stopped for good, until something was
  sent. A tunnel with nothing to do wakes the processor once a second, and not
  four times.
