- The system's tunnel takes all that it told a program's system it may send.
  The scale of a window leaves out its last bytes, up to 31 of them, and an
  acknowledgment that said so took them back: what was already on its way was
  sent a second time, hundreds of times a second in a fast upload.
- On a computer the tunnel takes 1 MiB of a connection before it is read, 512
  KiB before, and acknowledges it by halves. An upload costs a tenth less of
  the processor. On its way to a program there are 512 KiB of a connection at
  most, as before.
