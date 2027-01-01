- On Linux the engine gives back what a load took. The kernel backed its heap
  with pages of 2 MiB where the system allows that to every program (`always`,
  as on Debian and Red Hat), and most of them outlived the load: after eight
  downloads over XHTTP 34 MiB were held, and now 13. The speed is the same.
  `MIMALLOC_ALLOW_THP=1` in the environment allows them again.
