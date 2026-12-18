# Routing inside an olcRTC room

The mobile runtime's `setDirectRules` and the Rust client's `direct` list
accept the same lines. Bare rules still mean direct. A section header
sets the action for the following entries. The first matching section wins.
Unmatched traffic uses the room.

```text
[proxy]
domain:pay.example.org
[block]
domain:ads.example.org
203.0.113.0/24
[direct]
domain:example.org
```

In this example, payments use the room, ads and the listed subnet are
blocked, and other names under `example.org` go direct. A section can
appear again, so personal exceptions can precede a provider's groups.
Use `full:` for an exact name, `domain:` for a name and its subdomains,
and literals or CIDRs for IPs. Unknown headers fail validation. An empty
list clears routing. For compatibility with older engines the app prefixes each ordered line
(including headers) with `#@olc-v1 `, resets to `#@olc-v1 [direct]` before
any fallback lines, and appends its plain direct list. Older clients
ignore the annotated lines as comments and cannot enforce a block.

- SOCKS CONNECT rejects a blocked target with reply 2. For an IP target
  the client can also inspect the initial TLS or HTTP name. A name in
  an earlier section takes priority over a later prefix. In that case
  SOCKS success has already been sent, so a block closes the connection
  without sending the buffered data or opening a stream through the room.
- Both UDP paths discard blocked datagrams before allocating flows. A
  blocked question on UDP port 53 gets a local REFUSED response for a
  standard single question. Unsupported question encodings are dropped
  on a block. A blocked resolver address itself receives no packets.
- Name rules require a visible name. DNS over HTTPS, encrypted names,
  TCP DNS payloads and QUIC are not decoded. An address-only packet can
  be matched by prefix. The client does not resolve names to test IP rules.

No server or wire-protocol change is required.
