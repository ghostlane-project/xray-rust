#!/usr/bin/env bash
# windows-udp.sh <host|windows-report>
#
# A drop-in of p6-ci.sh: what a UDP socket reports on Windows and nowhere else.
#
#   windows-report  the refusal of a datagram sent earlier, and a datagram
#                   larger than the buffer, are errors of the next receive
#                   there. The tests of the readers that must go on after them:
#                   WireGuard's carrier, mKCP's and a room's; and of the setting
#                   that keeps the first kind from every carrier's socket.
#   host            nothing: the same tests are part of those crates' own runs,
#                   where no system reports either.
set -uo pipefail
mode="${1:?usage: windows-udp.sh host|windows-report}"
[ "$mode" = windows-report ] || exit 0
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
export CARGO_TERM_COLOR=never
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"

bad=0
# run <crate> <test>...: every test named has to have run, so that a renamed one is noticed.
run() {
    local crate="$1" out status=0; shift
    out="$(cargo test --locked --no-fail-fast -p "$crate" --lib -- --exact "$@" 2>&1)" || status=$?
    printf '%s\n' "$out"
    if [ "$status" = 0 ] && grep -q "test result: ok. $# passed" <<<"$out"; then
        echo "- $crate: $# passed" >> "$summary"
    else
        echo "- $crate: failed (cargo status $status, $# tests named)" >> "$summary"
        bad=1
    fi
}
{
    echo "### What only Windows reports to a UDP socket"
    echo
} >> "$summary"
run xray-transport \
    socket_options::tests::a_refused_datagram_is_the_next_receives_error_until_the_socket_is_told_not_to \
    kcp::tests::a_peer_that_starts_late_is_heard
run xray-wireguard \
    io::udp_receive_tests::a_refused_datagram_does_not_end_the_carrier \
    io::udp_receive_tests::a_datagram_larger_than_the_buffer_does_not_end_the_carrier \
    io::udp_receive_tests::a_carrier_that_fails_is_read_again_until_the_tunnel_ends
run olc-rtc \
    peer::tests::the_reader_goes_past_a_refused_and_an_oversized_datagram
exit "$bad"
