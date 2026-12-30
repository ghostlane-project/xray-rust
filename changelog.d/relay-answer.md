- A room reached over a relay leaves a relay host that loses its packets right
  after the bridge channel opened, as it already left one that never carried
  any. The bridge's hello now has five seconds of its own. Such a connection
  used to wait out the whole handshake and fail, and the next one could be
  offered the same host.
