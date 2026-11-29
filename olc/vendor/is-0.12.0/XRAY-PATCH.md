# is 0.12.0: three changes for the olcRTC engine

`is` is str0m's ICE crate. The olcRTC engine's connectivity checks are
written as a browser's (port plan section 8).

1. Chrome's binding request. `StunProfile::Chrome` (`set_stun_profile`,
   `set_network_info`, `src/stun.rs`) writes USERNAME, GOOG-NETWORK-INFO,
   ICE-CONTROLLING with USE-CANDIDATE (or ICE-CONTROLLED), PRIORITY, as
   libwebrtc does; upstream writes USERNAME, ICE-CONTROLLED/-CONTROLLING,
   PRIORITY, USE-CANDIDATE and never GOOG-NETWORK-INFO. A message is written
   in Chrome's order when it carries GOOG-NETWORK-INFO; the default profile is
   upstream's. Test: `stun::test::chrome_profile_rebuilds_chromes_binding_request`.
2. A relayed candidate ranks by its path to the TURN server.
   `Candidate::relayed_via` (`src/candidate.rs`) records the client's
   transport to the server, and the type preference follows it as libwebrtc's
   does (UDP 2, TCP 1, TLS 0); upstream keys it on the relayed address's
   protocol, which is UDP whatever the path. `Candidate::relayed` is unchanged.
3. A controlling agent nominates one pair at a time. Upstream's
   `evaluate_nomination` nominates the best succeeded pair and leaves every
   pair it nominated before nominated, and each check on a nominated pair
   carries USE-CANDIDATE: once a relayed pair answers first and a direct one
   later, both are checked with it for the rest of the session. An ice-lite
   peer sends on the pair of the last request with USE-CANDIDATE. On VK Calls
   (live, 2026-11-29) the SFU then sent the Rust client's media over the
   direct path and the TURN relay in turn, about 60 % and 40 %, and delivered
   about 40 % of the packets it numbered; the Go engine (pion) nominated one
   pair, sent USE-CANDIDATE twice, and got every numbered packet on the direct
   path. The patch, `src/agent.rs` `evaluate_nomination` and
   `src/pair.rs` `CandidatePair::unnominate`: a controlling agent (not
   ice-lite) that nominates a pair un-nominates every other, whose checks go
   on without USE-CANDIDATE, as libwebrtc's (USE-CANDIDATE on the selected
   connection only) and pion's (one nominated pair). Test:
   `agent::test::controlling_nominates_one_pair_at_a_time`, which failed
   before the patch (both pairs' checks carried USE-CANDIDATE).
   In a capture the fault shows as ChannelData from a TURN server (first
   byte 0x40 to 0x7f) carrying the same SSRCs as the direct RTP on the same
   local socket, and binding requests with USE-CANDIDATE (attribute 0x0025)
   on more than one pair; in the engine's log, `ICE nominated pair: relay`
   followed by `direct udp (moved)`.

Source: the unchanged-version crates.io `is` **0.12.0** archive, SHA256
`72dd0494853a6c3769c87adc610e8b228fd8c65c41cc4d2717ff6151ee2d6c73`. The
vendored copy keeps `Cargo.toml`, `README.md` and `src/`; the published
lockfile, `Cargo.toml.orig` and `.cargo_vcs_info.json` are left out.
`XRAY-PATCH.diff` reconstructs those three paths from the archive with zero
fuzz. `scripts/check-vendored-sources.sh` verifies the archive, the exact
reconstruction and the crate's library tests from an isolated copy. The
workspace uses it through `[patch.crates-io]`.
