- On Linux an upload is moved by the kernel too, once nothing is left to
  encode: with a freedom outbound from its first byte, with VLESS Vision once
  the upload is direct. VLESS over plain TCP is moved so in both directions
  behind its headers. Downloads were already; uploads were copied, as
  Xray-core copies them. A direction holds its pipe only while bytes are
  under way, so many open connections no longer use up the pipes the kernel
  gives one user, and a fast download lets the other connections run every
  512 KiB.
