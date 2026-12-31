- A connection that is open and carries nothing holds 2 KiB of heap beside its
  outbound's stream instead of 3.2. The futures of its relay kept what they
  were given beside the variables they moved it to, and what closes it was a
  channel of its own.
