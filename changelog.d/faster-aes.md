- AES-GCM comes from the cipher library that is the faster one on the
  processor: *ring* on x86-64 with VAES where aws-lc has no AVX-512 path for it
  (Intel's 12th generation and later, Ryzen 5000, and every such processor
  under Windows), aws-lc everywhere else. There a gigabyte costs a little over
  half of the processor time it took to encrypt. It covers TLS, REALITY, QUIC,
  VMess, Shadowsocks and VLESS Encryption; a ClientHello stays what it was.
