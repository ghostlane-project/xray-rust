- The olcRTC client reaches Yandex Telemost (`telemost`, with the room's link
  or bare id), over `vp8channel` alone. Its frames say they are keyframes only
  when a call begins, after a reconnect and when the relay asks, since that
  relay drops nearly every frame that says so.
