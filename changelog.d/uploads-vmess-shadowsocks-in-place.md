- Uploads through VMess and Shadowsocks over plain TCP are encrypted where
  their bytes are, and what a relay reads at once leaves in one write. Each
  record was copied first, and 64 KiB left as three writes, the last of them a
  few hundred bytes long.
