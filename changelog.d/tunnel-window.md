- The system's tunnel takes all that it told a program's system it may send.
  The scale of a window leaves out its last bytes, up to 31 of them, and an
  acknowledgment that said so took them back: what was already on its way was
  sent a second time, hundreds of times a second in a fast upload.
- On a computer the tunnel takes up to 2 MiB of a connection before it is read,
  and took 512 KiB. On Linux a fast upload is written to the server in parts of
  768 KiB, one acknowledgment for each, where there was one for 128 KiB: a tenth
  to a quarter less of the processor. On its way to a program there are 512 KiB
  of a connection at most, as before.
- An upload to a slow server waits in the program: the tunnel takes of it what
  the server does in 10 to 20 ms, 64 KiB at least, where it took all it could.
  The buffers of an upload are given back a moment after it is over.
