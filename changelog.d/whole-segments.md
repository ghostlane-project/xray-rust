- What an application uploads over TCP leaves in full packets. Every write of
  128 KiB had left a third packet of a few hundred bytes behind two of 64 KiB,
  which the server acknowledged by itself.
