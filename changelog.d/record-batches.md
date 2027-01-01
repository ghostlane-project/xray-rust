- VMess and Shadowsocks downloads: up to 64 KiB of records are read at once and
  opened in the relay's buffer, where they were read one or two at a time and
  copied from a buffer of the connection's own.
