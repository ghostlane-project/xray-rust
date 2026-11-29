// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the A/B capture's
// parser (zz_rust_live_wire_test.go) on frames made here.

package gate

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// wireFrame is an Ethernet frame of one IPv4 or IPv6 datagram.
func wireFrame(src, dst string, proto byte, sport, dport uint16, payload []byte) []byte {
	s, d := net.ParseIP(src), net.ParseIP(dst)
	var l4 []byte
	switch proto {
	case 17:
		l4 = make([]byte, 8, 8+len(payload))
		binary.BigEndian.PutUint16(l4[4:6], uint16(8+len(payload)))
	case 6:
		l4 = make([]byte, 20, 20+len(payload))
		l4[12] = 5 << 4
	}
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	l4 = append(l4, payload...)
	frame := make([]byte, 14)
	if s4 := s.To4(); s4 != nil {
		binary.BigEndian.PutUint16(frame[12:14], 0x0800)
		ip := make([]byte, 20)
		ip[0], ip[9] = 0x45, proto
		binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(l4)))
		copy(ip[12:16], s4)
		copy(ip[16:20], d.To4())
		return append(append(frame, ip...), l4...)
	}
	binary.BigEndian.PutUint16(frame[12:14], 0x86dd)
	ip := make([]byte, 40)
	ip[0], ip[6] = 0x60, proto
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(l4)))
	copy(ip[8:24], s.To16())
	copy(ip[24:40], d.To16())
	return append(append(frame, ip...), l4...)
}

func wireRTPPacket(ssrc uint32, seq uint16, ts uint32, twcc uint16) []byte {
	p := make([]byte, 12, 40)
	p[0], p[1] = 0x90, 104
	binary.BigEndian.PutUint16(p[2:4], seq)
	binary.BigEndian.PutUint32(p[4:8], ts)
	binary.BigEndian.PutUint32(p[8:12], ssrc)
	p = append(p, 0xbe, 0xde, 0, 1, wireTWCCID<<4|1, byte(twcc>>8), byte(twcc), 0)
	return append(p, make([]byte, 100)...)
}

func wireSTUN(typ uint16, attrs ...uint16) []byte {
	p := make([]byte, 20)
	binary.BigEndian.PutUint16(p[0:2], typ)
	binary.BigEndian.PutUint32(p[4:8], 0x2112a442)
	for _, a := range attrs {
		var h [8]byte
		binary.BigEndian.PutUint16(h[0:2], a)
		binary.BigEndian.PutUint16(h[2:4], 4)
		p = append(p, h[:]...)
	}
	return p
}

func TestWireCountsFlowsSTUNAndSSRCs(t *testing.T) {
	w := &wireCapture{local: map[string]bool{"10.0.0.1": true, "2001:db8::1": true}, flows: map[flowKey]*flowState{},
		union: map[int64]map[uint32]*ssrcCounts{}, onFlows: map[int64]map[uint32]map[flowKey]int{},
		lastSeq: map[uint32]int64{}}
	at := time.Date(2026, 11, 29, 8, 0, 3, 0, time.UTC)
	w.packet(1, wireFrame("10.0.0.1", "1.2.3.4", 17, 5000, 3478, wireSTUN(0x0001, 0x0006, 0x0025, 0x0008)), at)
	w.packet(1, wireFrame("10.0.0.1", "1.2.3.4", 17, 5000, 3478, wireSTUN(0x0001, 0x0006, 0x0008)), at)
	w.packet(1, wireFrame("1.2.3.4", "10.0.0.1", 17, 3478, 5000, wireSTUN(0x0101, 0x0020)), at)
	for _, p := range []struct {
		seq, twcc uint16
		ts        uint32
	}{{1, 10, 1000}, {2, 11, 4000}, {4, 13, 7000}, {5, 14, 1_000_000_000}} {
		w.packet(1, wireFrame("1.2.3.4", "10.0.0.1", 17, 3478, 5000, wireRTPPacket(7, p.seq, p.ts, p.twcc)), at)
	}
	w.packet(1, wireFrame("1.2.3.4", "10.0.0.1", 17, 3478, 5001, wireRTPPacket(7, 3, 5500, 12)), at)
	sr := make([]byte, 28)
	sr[0], sr[1] = 0x80, 200
	binary.BigEndian.PutUint32(sr[4:8], 9)
	w.packet(1, wireFrame("1.2.3.4", "10.0.0.1", 17, 3478, 5000, sr), at)
	w.packet(1, wireFrame("10.0.0.1", "1.2.3.4", 6, 40000, 443, make([]byte, 50)), at)
	w.packet(1, wireFrame("2001:db8::9", "2001:db8::1", 17, 3478, 6000, wireRTPPacket(8, 1, 0, 1)), at)
	w.packet(1, wireFrame("10.0.0.1", "8.8.8.8", 17, 7000, 53, []byte{1, 2, 3}), at)
	// Two DTLS records in one datagram out, one inside ChannelData in.
	rec := func(typ byte, n int) []byte {
		h := make([]byte, 13, 13+n)
		h[0], h[1], h[2] = typ, 0xfe, 0xfd
		binary.BigEndian.PutUint16(h[11:13], uint16(n))
		return append(h, make([]byte, n)...)
	}
	w.packet(1, wireFrame("10.0.0.1", "5.6.7.8", 17, 5100, 3478, append(rec(23, 1100), rec(21, 2)...)), at)
	cd := []byte{0x40, 0x00, 0, 0}
	binary.BigEndian.PutUint16(cd[2:4], 13+300)
	w.packet(1, wireFrame("5.6.7.8", "10.0.0.1", 17, 3478, 5100, append(cd, rec(23, 300)...)), at)
	w.packet(1, wireFrame("10.0.0.1", "9.9.9.9", 6, 40001, 443, make([]byte, 1400)), at)
	big := make([]byte, 1400)
	for range 80 {
		w.packet(1, wireFrame("9.9.9.9", "10.0.0.1", 6, 443, 40001, big), at)
	}
	got := strings.Join(w.lines(), "\n")
	for _, want := range []string{
		"08:00:00 udp :5000 <-> 1.2.3.4:3478 in 6 packets 536 bytes (54/s), out 2 packets 80 bytes (8/s)",
		"STUN binding requests out 2 (USE-CANDIDATE 1, 0 unread), answers in 1",
		"rx ssrc 7 pt 104:4: 4 packets (0/s) 480 bytes (48/s), numbers advanced 5 (0/s), 1 gaps, 0 late, 0 seq steps, 1 ts steps",
		"rx 4 transport-wide numbers (0/s), advanced 5 (0/s), 1 skipped, 0 late",
		"rx SRs by sender ssrc 9: 1",
		"08:00:00 tcp :40000 <-> 1.2.3.4:443 in 0 packets 0 bytes (0/s), out 1 packets 50 bytes (5/s)",
		"udp :6000 <-> [2001:db8::9]:3478",
		"ssrc 7 on 2 flows (udp :5000 <-> 1.2.3.4:3478 4, udp :5001 <-> 1.2.3.4:3478 1): 5 packets together, numbers advanced 5",
		"DTLS records in: 1 application data (0/s), 300 bytes (30/s), mean 300, largest 300, 0 of 1000 bytes or more; 0 other",
		"DTLS records out: 1 application data (0/s), 1100 bytes (110/s), mean 1100, largest 1100, 1 of 1000 bytes or more; 1 other",
		"other flow tcp :40001 <-> 9.9.9.9:443",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "8.8.8.8") {
		t.Errorf("a DNS flow was said:\n%s", got)
	}
}
