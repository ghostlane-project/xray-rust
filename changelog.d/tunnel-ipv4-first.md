- WireGuard and MASQUE try a site's IPv4 addresses before its IPv6 ones. A
  server that gives out an IPv6 address and has no IPv6 internet took the
  connection and closed it without a byte, so sites with both did not open.
