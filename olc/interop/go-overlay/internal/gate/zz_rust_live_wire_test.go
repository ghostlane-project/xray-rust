// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the VK S2 diagnosis's
// A/B. The live step counts every UDP and TCP flow of the runner off a packet
// capture (tcpdump through sudo, as a CI runner allows), so the Go client and
// the Rust client, one after the other in the same room, are read the same
// way: SRTP keeps an RTP header and the first RTCP header of a datagram in
// the clear, STUN is in the clear. Per flow (local port, remote address and
// port, protocol) and 10 s, for the flows to the addresses that carried
// media or STUN: packets and bytes each way; STUN binding requests out (with
// USE-CANDIDATE) and answers in; RTP received by SSRC and payload type with
// its rate, how far its sequence numbers advanced, gaps, and timestamp and
// sequence steps; the transport-wide numbers received, skipped and advanced;
// RTP sent; RTCP datagrams each way by the type of their first packet, and
// the SRs received by sender SSRC (their counts are encrypted). An SSRC that
// arrives on more than one flow in a bucket is said. The local addresses are
// never written, only local ports; the capture is deleted once read.

package gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openlibrecommunity/olcrtc/internal/logger"
)

// liveAB turns the A/B on for every carrier's live step (a diagnosis branch).
const liveAB = true

// wireClient logs when each start and stop of its client happens, so the
// wire's ports and buckets can be told apart; verbose turns the engine's own
// debug lines on for engineVerboseFor from each start, the whole run (the Go client
// runs in this process; pion's own trace and debug lines are left out).
type wireClient struct {
	Client
	logf    func(string, ...any)
	verbose bool
}

const engineVerboseFor = 20 * time.Minute

func (c wireClient) Start(ctx context.Context, ep Endpoint) (*Tunnel, error) {
	c.logf("wire: client %s starts at %s UTC", c.Name(), time.Now().UTC().Format("15:04:05.000"))
	if c.verbose {
		engineVerbose()
	}
	tun, err := c.Client.Start(ctx, ep)
	if err != nil {
		c.logf("wire: client %s did not start: %v", c.Name(), err)
		return tun, err
	}
	c.logf("wire: client %s up at %s UTC", c.Name(), time.Now().UTC().Format("15:04:05.000"))
	stop, name, logf := tun.Stop, c.Name(), c.logf
	tun.Stop = func() {
		logf("wire: client %s stops at %s UTC", name, time.Now().UTC().Format("15:04:05.000"))
		stop()
	}
	return tun, nil
}

var (
	verboseOnce sync.Once
	verboseMu   sync.Mutex
	verboseGen  int
)

// engineVerbose turns the engine's debug lines on for engineVerboseFor.
func engineVerbose() {
	verboseOnce.Do(func() { log.SetOutput(pionFilter{w: log.Writer()}) })
	verboseMu.Lock()
	verboseGen++
	gen := verboseGen
	verboseMu.Unlock()
	logger.SetVerbose(true)
	time.AfterFunc(engineVerboseFor, func() {
		verboseMu.Lock()
		defer verboseMu.Unlock()
		if gen == verboseGen {
			logger.SetVerbose(false)
		}
	})
}

// pionFilter drops pion's own trace and debug lines.
type pionFilter struct{ w io.Writer }

func (f pionFilter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("] TRACE: ")) || bytes.Contains(p, []byte("] DEBUG: ")) {
		return len(p), nil
	}
	return f.w.Write(p)
}

// wireTWCCID is the transport-wide extension's id in VK's offers.
const wireTWCCID = 4

// wireBucket is how much time one line of the summary covers.
const wireBucket = 10 * time.Second

// startWire starts the capture into dir; the returned stop ends it, writes
// dir/wire-ab.txt and logs it. A runner without tcpdump or sudo logs why.
func startWire(dir string, logf func(string, ...any)) func() {
	pcap := filepath.Join(dir, "wire-ab.pcap")
	if err := exec.Command("sudo", "-n", "sh", "-c", "command -v tcpdump").Run(); err != nil {
		out, err := exec.Command("sudo", "-n", "sh", "-c",
			"timeout 180 apt-get update -qq && timeout 180 apt-get install -y -qq tcpdump").CombinedOutput()
		if err != nil {
			logf("wire: no tcpdump and none installed: %v: %s", err, lastLines(out, 5))
			return func() {}
		}
	}
	// -Z root: tcpdump would otherwise drop to its own user before it opens
	// the file in a directory that user cannot write.
	cmd := exec.Command("sudo", "-n", "tcpdump", "-i", "any", "-s", "256", "-U", "-n", "-Z", "root", "-w", pcap,
		"(udp or tcp) and not net 127.0.0.0/8 and not ip6 host ::1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		logf("wire: no capture: %v", err)
		return func() {}
	}
	logf("wire: capturing UDP and TCP (tcpdump pid %d)", cmd.Process.Pid)
	return func() {
		// sudo hands the signal on to tcpdump, which flushes and ends.
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = exec.Command("sudo", "-n", "pkill", "-INT", "-f", "tcpdump -i any -s 256").Run()
			<-done
		}
		if s := strings.TrimSpace(stderr.String()); s != "" {
			logf("wire: tcpdump said: %s", lastLines([]byte(s), 3))
		}
		_ = exec.Command("sudo", "-n", "chmod", "0644", pcap).Run()
		lines, err := readWire(pcap)
		_ = exec.Command("sudo", "-n", "rm", "-f", pcap).Run()
		_ = os.Remove(pcap)
		if err != nil {
			logf("wire: capture unread: %v", err)
		}
		out := strings.Join(lines, "\n") + "\n"
		_ = os.WriteFile(filepath.Join(dir, "wire-ab.txt"), []byte(out), 0o644)
		for _, l := range lines {
			logf("wire: %s", l)
		}
	}
}

// flowKey is one flow: a local port, a remote address and port, a protocol.
type flowKey struct {
	lport  uint16
	remote string
	proto  string
}

func (k flowKey) String() string { return fmt.Sprintf("%s :%d <-> %s", k.proto, k.lport, k.remote) }

// ssrcCounts is one received SSRC's counts in a bucket.
type ssrcCounts struct {
	packets, bytes, gaps, late, tsSteps, seqSteps int
	first, max                                    int64
	have                                          bool
	pts                                           map[uint8]int
}

func (c *ssrcCounts) number(ext int64) {
	if !c.have {
		c.first, c.max, c.have = ext, ext, true
		return
	}
	c.first, c.max = min(c.first, ext), max(c.max, ext)
}

// flowCounts is one flow's bucket.
type flowCounts struct {
	pktIn, pktOut, bytesIn, bytesOut                int
	stunReqOut, stunUCOut, stunUCUnknown            int
	stunRespIn, stunReqIn, stunRespOut, stunOtherIn int
	dtlsIn, dtlsOut, turnIn, turnOut, rtpOut        int
	rx                                              map[uint32]*ssrcCounts
	numbers, skipped, numbersLate                   int
	twcc                                            ssrcCounts
	rtcpOut, rtcpIn                                 map[string]int
	srIn                                            map[uint32]int
	// DTLS records by direction (0 in, 1 out), direct or inside ChannelData:
	// application data's count, bytes, largest and those of 1000 bytes or
	// more; the other content types' count.
	appRec, appBytes, appMax, appBig, otherRec [2]int
}

func newFlowCounts() *flowCounts {
	return &flowCounts{rx: map[uint32]*ssrcCounts{}, rtcpOut: map[string]int{}, rtcpIn: map[string]int{},
		srIn: map[uint32]int{}}
}

// flowState is one flow's buckets and running state.
type flowState struct {
	buckets         map[int64]*flowCounts
	all             *flowCounts
	lastSeq         map[uint32]int64
	lastTS          map[uint32]uint32
	maxTWCC         int64
	haveTWCC        bool
	media           bool
	firstAt, lastAt time.Time
}

// wireCapture is the whole capture's counts.
type wireCapture struct {
	local map[string]bool
	flows map[flowKey]*flowState
	// Per bucket and SSRC, the flows it arrived on and its numbers across
	// them, extended by the SSRC's own running number over every flow.
	union   map[int64]map[uint32]*ssrcCounts
	onFlows map[int64]map[uint32]map[flowKey]int
	lastSeq map[uint32]int64
}

func readWire(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	var gh [24]byte
	if _, err := io.ReadFull(r, gh[:]); err != nil {
		return nil, fmt.Errorf("pcap header: %w", err)
	}
	var order binary.ByteOrder = binary.LittleEndian
	nano := false
	switch binary.LittleEndian.Uint32(gh[0:4]) {
	case 0xa1b2c3d4:
	case 0xa1b23c4d:
		nano = true
	default:
		switch binary.BigEndian.Uint32(gh[0:4]) {
		case 0xa1b2c3d4:
			order = binary.BigEndian
		case 0xa1b23c4d:
			order, nano = binary.BigEndian, true
		default:
			return nil, errors.New("not a pcap file")
		}
	}
	link := order.Uint32(gh[20:24])
	w := &wireCapture{local: localIPs(), flows: map[flowKey]*flowState{},
		union: map[int64]map[uint32]*ssrcCounts{}, onFlows: map[int64]map[uint32]map[flowKey]int{},
		lastSeq: map[uint32]int64{}}
	var rh [16]byte
	buf := make([]byte, 1<<16)
	records := 0
	for {
		if _, err := io.ReadFull(r, rh[:]); err != nil {
			break
		}
		sec, frac := order.Uint32(rh[0:4]), order.Uint32(rh[4:8])
		incl := order.Uint32(rh[8:12])
		if incl > uint32(len(buf)) {
			return nil, errors.New("a record larger than 64 KiB")
		}
		if _, err := io.ReadFull(r, buf[:incl]); err != nil {
			break
		}
		records++
		at := time.Unix(int64(sec), int64(frac)*1000)
		if nano {
			at = time.Unix(int64(sec), int64(frac))
		}
		w.packet(link, buf[:incl], at)
	}
	return append([]string{fmt.Sprintf("%d frames captured, link type %d", records, link)}, w.lines()...), nil
}

func localIPs() map[string]bool {
	out := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out[n.IP.String()] = true
		}
	}
	return out
}

// packet counts one captured frame.
func (w *wireCapture) packet(link uint32, d []byte, at time.Time) {
	var ethertype uint16
	var l3 []byte
	switch link {
	case 113: // LINUX_SLL
		if len(d) < 16 {
			return
		}
		ethertype, l3 = binary.BigEndian.Uint16(d[14:16]), d[16:]
	case 276: // LINUX_SLL2
		if len(d) < 20 {
			return
		}
		ethertype, l3 = binary.BigEndian.Uint16(d[0:2]), d[20:]
	case 1: // Ethernet
		if len(d) < 14 {
			return
		}
		ethertype, l3 = binary.BigEndian.Uint16(d[12:14]), d[14:]
	default:
		return
	}
	var src, dst net.IP
	var proto byte
	var l4 []byte
	var l4len int
	switch ethertype {
	case 0x0800:
		if len(l3) < 20 || l3[0]>>4 != 4 {
			return
		}
		ihl := int(l3[0]&0x0f) * 4
		if len(l3) < ihl {
			return
		}
		src, dst, proto = net.IP(l3[12:16]), net.IP(l3[16:20]), l3[9]
		l4, l4len = l3[ihl:], int(binary.BigEndian.Uint16(l3[2:4]))-ihl
	case 0x86dd:
		if len(l3) < 40 || l3[0]>>4 != 6 {
			return
		}
		src, dst, proto = net.IP(l3[8:24]), net.IP(l3[24:40]), l3[6]
		l4, l4len = l3[40:], int(binary.BigEndian.Uint16(l3[4:6]))
	default:
		return
	}
	out := w.local[src.String()] && !w.local[dst.String()]
	in := w.local[dst.String()] && !w.local[src.String()]
	if !out && !in {
		return
	}
	remoteIP := src
	if out {
		remoteIP = dst
	}
	var key flowKey
	var payload []byte
	var size int
	switch proto {
	case 17:
		if len(l4) < 8 {
			return
		}
		sport, dport := binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		key = flowKey{lport: dport, remote: net.JoinHostPort(remoteIP.String(), fmt.Sprint(sport)), proto: "udp"}
		if out {
			key = flowKey{lport: sport, remote: net.JoinHostPort(remoteIP.String(), fmt.Sprint(dport)), proto: "udp"}
		}
		payload, size = l4[8:], int(binary.BigEndian.Uint16(l4[4:6]))-8
	case 6:
		if len(l4) < 20 {
			return
		}
		sport, dport := binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		key = flowKey{lport: dport, remote: net.JoinHostPort(remoteIP.String(), fmt.Sprint(sport)), proto: "tcp"}
		if out {
			key = flowKey{lport: sport, remote: net.JoinHostPort(remoteIP.String(), fmt.Sprint(dport)), proto: "tcp"}
		}
		size = l4len - int(l4[12]>>4)*4
	default:
		return
	}
	fs := w.flows[key]
	if fs == nil {
		fs = &flowState{buckets: map[int64]*flowCounts{}, all: newFlowCounts(),
			lastSeq: map[uint32]int64{}, lastTS: map[uint32]uint32{}, firstAt: at}
		w.flows[key] = fs
	}
	fs.lastAt = at
	bk := at.Truncate(wireBucket).Unix()
	b := fs.buckets[bk]
	if b == nil {
		b = newFlowCounts()
		fs.buckets[bk] = b
	}
	both := []*flowCounts{b, fs.all}
	for _, c := range both {
		if out {
			c.pktOut++
			c.bytesOut += size
		} else {
			c.pktIn++
			c.bytesIn += size
		}
	}
	if proto != 17 || len(payload) == 0 {
		return
	}
	switch first := payload[0]; {
	case first <= 3:
		if stunCount(both, payload, out) {
			fs.media = true
		}
	case first >= 20 && first <= 63:
		fs.media = true
		for _, c := range both {
			if out {
				c.dtlsOut++
			} else {
				c.dtlsIn++
			}
		}
		dtlsRecords(both, payload, out)
	case first >= 64 && first <= 79:
		// TURN ChannelData: a four-byte header before what it relays.
		for _, c := range both {
			if out {
				c.turnOut++
			} else {
				c.turnIn++
			}
		}
		if len(payload) >= 16 && payload[4]>>6 == 2 {
			fs.media = true
			w.rtpOrRTCP(fs, key, b, bk, payload[4:], size-4, out)
		} else if len(payload) >= 17 && payload[4] >= 20 && payload[4] <= 63 {
			fs.media = true
			dtlsRecords(both, payload[4:], out)
		}
	case first>>6 == 2:
		if len(payload) >= 8 {
			fs.media = true
			w.rtpOrRTCP(fs, key, b, bk, payload, size, out)
		}
	}
}

// dtlsRecords counts the DTLS records of one datagram.
func dtlsRecords(both []*flowCounts, p []byte, out bool) {
	dir := 0
	if out {
		dir = 1
	}
	for len(p) >= 13 {
		typ, n := p[0], int(binary.BigEndian.Uint16(p[11:13]))
		for _, c := range both {
			if typ == 23 {
				c.appRec[dir]++
				c.appBytes[dir] += n
				c.appMax[dir] = max(c.appMax[dir], n)
				if n >= 1000 {
					c.appBig[dir]++
				}
			} else {
				c.otherRec[dir]++
			}
		}
		if len(p) < 13+n {
			return
		}
		p = p[13+n:]
	}
}

// stunCount counts a STUN message; false when it is not one.
func stunCount(both []*flowCounts, p []byte, out bool) bool {
	if len(p) < 20 || binary.BigEndian.Uint32(p[4:8]) != 0x2112a442 {
		return false
	}
	typ := binary.BigEndian.Uint16(p[0:2])
	uc, known := false, false
	if typ == 0x0001 && out {
		for at := 20; at+4 <= len(p); {
			attr, l := binary.BigEndian.Uint16(p[at:at+2]), int(binary.BigEndian.Uint16(p[at+2:at+4]))
			if attr == 0x0025 {
				uc, known = true, true
				break
			}
			if attr == 0x0008 || attr == 0x8028 {
				known = true
				break
			}
			at += 4 + (l+3)&^3
		}
	}
	for _, c := range both {
		switch {
		case typ == 0x0001 && out:
			c.stunReqOut++
			if uc {
				c.stunUCOut++
			} else if !known {
				c.stunUCUnknown++
			}
		case typ == 0x0001:
			c.stunReqIn++
		case typ&0x0110 == 0x0100 && !out:
			c.stunRespIn++
		case typ&0x0110 == 0x0100:
			c.stunRespOut++
		case !out:
			c.stunOtherIn++
		}
	}
	return true
}

// rtpOrRTCP counts one RTP or RTCP datagram of a flow.
func (w *wireCapture) rtpOrRTCP(fs *flowState, key flowKey, b *flowCounts, bk int64, d []byte, size int, out bool) {
	both := []*flowCounts{b, fs.all}
	if d[1] >= 192 && d[1] <= 223 {
		name := rtcpName(d[1], d[0]&0x1f)
		for _, c := range both {
			if out {
				c.rtcpOut[name]++
			} else {
				c.rtcpIn[name]++
				if d[1] == 200 {
					c.srIn[binary.BigEndian.Uint32(d[4:8])]++
				}
			}
		}
		return
	}
	if len(d) < 12 {
		return
	}
	if out {
		for _, c := range both {
			c.rtpOut++
		}
		return
	}
	pt := d[1] & 0x7f
	seq := binary.BigEndian.Uint16(d[2:4])
	ts := binary.BigEndian.Uint32(d[4:8])
	ssrc := binary.BigEndian.Uint32(d[8:12])
	ext := int64(seq)
	step, tsStep, delta, known := false, false, int64(0), false
	if last, ok := fs.lastSeq[ssrc]; ok {
		known = true
		ext = nearest16(last, seq)
		delta = ext - last
		step = delta > 1000 || delta < -1000
		ts0 := fs.lastTS[ssrc]
		tsStep = min(ts-ts0, ts0-ts) > 900_000
		if delta > 0 || step {
			fs.lastSeq[ssrc] = ext
		}
	} else {
		fs.lastSeq[ssrc] = ext
	}
	fs.lastTS[ssrc] = ts
	for _, c := range both {
		s := c.rx[ssrc]
		if s == nil {
			s = &ssrcCounts{pts: map[uint8]int{}}
			c.rx[ssrc] = s
		}
		s.packets++
		s.bytes += size
		s.pts[pt]++
		if step {
			// A step restarts the range: the advance is counted from here.
			s.seqSteps++
			s.first, s.max = ext, ext
		} else {
			s.number(ext)
		}
		if known && !step {
			switch {
			case delta > 1:
				s.gaps += int(delta - 1)
			case delta <= 0:
				s.late++
			}
		}
		if tsStep {
			s.tsSteps++
		}
	}
	// The SSRC across every flow.
	gext := int64(seq)
	if last, ok := w.lastSeq[ssrc]; ok {
		gext = nearest16(last, seq)
		if gext > last {
			w.lastSeq[ssrc] = gext
		}
	} else {
		w.lastSeq[ssrc] = gext
	}
	if w.union[bk] == nil {
		w.union[bk], w.onFlows[bk] = map[uint32]*ssrcCounts{}, map[uint32]map[flowKey]int{}
	}
	u := w.union[bk][ssrc]
	if u == nil {
		u = &ssrcCounts{pts: map[uint8]int{}}
		w.union[bk][ssrc] = u
		w.onFlows[bk][ssrc] = map[flowKey]int{}
	}
	u.packets++
	u.number(gext)
	w.onFlows[bk][ssrc][key]++
	// The transport-wide number.
	n, ok := twccNumber(d)
	if !ok {
		return
	}
	text := int64(n)
	if fs.haveTWCC {
		text = nearest16(fs.maxTWCC, n)
	}
	for _, c := range both {
		c.numbers++
		c.twcc.number(text)
		switch {
		case !fs.haveTWCC:
		case text > fs.maxTWCC:
			c.skipped += int(text - fs.maxTWCC - 1)
		default:
			c.numbersLate++
		}
	}
	if !fs.haveTWCC || text > fs.maxTWCC {
		fs.maxTWCC, fs.haveTWCC = text, true
	}
}

func rtcpName(pt, fmtField byte) string {
	switch pt {
	case 200:
		return "SR"
	case 201:
		return "RR"
	case 202:
		return "SDES"
	case 203:
		return "BYE"
	case 205:
		switch fmtField {
		case 1:
			return "NACK"
		case 15:
			return "TWCC"
		}
		return fmt.Sprintf("RTPFB-%d", fmtField)
	case 206:
		switch fmtField {
		case 1:
			return "PLI"
		case 4:
			return "FIR"
		case 15:
			return "PSFB-15"
		}
		return fmt.Sprintf("PSFB-%d", fmtField)
	case 207:
		return "XR"
	}
	return fmt.Sprintf("PT%d", pt)
}

// nearest16 extends a 16-bit number next to last, an extended one.
func nearest16(last int64, n uint16) int64 {
	base := last &^ 0xffff
	best := base | int64(n)
	for _, c := range []int64{best - 1<<16, best + 1<<16} {
		if abs64(c-last) < abs64(best-last) {
			best = c
		}
	}
	return best
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// twccNumber reads the transport-wide number off a one-byte header extension.
func twccNumber(d []byte) (uint16, bool) {
	if d[0]&0x10 == 0 {
		return 0, false
	}
	at := 12 + 4*int(d[0]&0x0f)
	if len(d) < at+4 || binary.BigEndian.Uint16(d[at:at+2]) != 0xbede {
		return 0, false
	}
	end := at + 4 + 4*int(binary.BigEndian.Uint16(d[at+2:at+4]))
	if end > len(d) {
		end = len(d)
	}
	for i := at + 4; i < end; {
		id := d[i] >> 4
		if id == 0 {
			i++
			continue
		}
		if id == 15 {
			break
		}
		l := int(d[i]&0x0f) + 1
		if id == wireTWCCID && l == 2 && i+3 <= end {
			return binary.BigEndian.Uint16(d[i+1 : i+3]), true
		}
		i += 1 + l
	}
	return 0, false
}

// lines is the summary: the flows to the addresses that carried media or
// STUN, each bucket and then in all; the SSRCs seen on more than one flow in
// a bucket; the other flows in all.
func (w *wireCapture) lines() []string {
	mediaIPs := map[string]bool{}
	for k, fs := range w.flows {
		if fs.media {
			host, _, _ := net.SplitHostPort(k.remote)
			mediaIPs[host] = true
		}
	}
	keys := make([]flowKey, 0, len(w.flows))
	for k := range w.flows {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.lport != b.lport {
			return a.lport < b.lport
		}
		if a.remote != b.remote {
			return a.remote < b.remote
		}
		return a.proto < b.proto
	})
	var out, other []string
	for _, k := range keys {
		fs := w.flows[k]
		host, _, _ := net.SplitHostPort(k.remote)
		if !mediaIPs[host] {
			if (k.proto == "udp" && !strings.HasSuffix(k.remote, ":53") && fs.all.pktIn+fs.all.pktOut >= 20) ||
				(k.proto == "tcp" && fs.all.bytesIn+fs.all.bytesOut >= 100_000) {
				other = append(other, fmt.Sprintf("other flow %s %s-%s: %s", k,
					fs.firstAt.UTC().Format("15:04:05"), fs.lastAt.UTC().Format("15:04:05"), describeFlow(fs.all, 0)))
			}
			continue
		}
		times := make([]int64, 0, len(fs.buckets))
		for t := range fs.buckets {
			times = append(times, t)
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		for _, t := range times {
			out = append(out, fmt.Sprintf("%s %s %s", time.Unix(t, 0).UTC().Format("15:04:05"), k,
				describeFlow(fs.buckets[t], wireBucket.Seconds())))
		}
		span := fs.lastAt.Sub(fs.firstAt).Seconds()
		out = append(out, fmt.Sprintf("in all %s %s-%s: %s", k, fs.firstAt.UTC().Format("15:04:05"),
			fs.lastAt.UTC().Format("15:04:05"), describeFlow(fs.all, span)))
	}
	buckets := make([]int64, 0, len(w.onFlows))
	for t := range w.onFlows {
		buckets = append(buckets, t)
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i] < buckets[j] })
	for _, t := range buckets {
		ssrcs := make([]uint32, 0, len(w.onFlows[t]))
		for s, flows := range w.onFlows[t] {
			if len(flows) > 1 {
				ssrcs = append(ssrcs, s)
			}
		}
		sort.Slice(ssrcs, func(i, j int) bool { return ssrcs[i] < ssrcs[j] })
		for _, s := range ssrcs {
			var parts []string
			for k, n := range w.onFlows[t][s] {
				parts = append(parts, fmt.Sprintf("%s %d", k, n))
			}
			sort.Strings(parts)
			u := w.union[t][s]
			out = append(out, fmt.Sprintf("%s ssrc %d on %d flows (%s): %d packets together, numbers advanced %d",
				time.Unix(t, 0).UTC().Format("15:04:05"), s, len(parts), strings.Join(parts, ", "), u.packets,
				u.max-u.first+1))
		}
	}
	return append(out, other...)
}

// describeFlow says a flow's counts; secs > 0 adds the rates over that time.
func describeFlow(c *flowCounts, secs float64) string {
	rate := func(n int) string {
		if secs <= 0 {
			return ""
		}
		return fmt.Sprintf(" (%.0f/s)", float64(n)/secs)
	}
	parts := []string{fmt.Sprintf("in %d packets %d bytes%s, out %d packets %d bytes%s",
		c.pktIn, c.bytesIn, rate(c.bytesIn), c.pktOut, c.bytesOut, rate(c.bytesOut))}
	if c.stunReqOut+c.stunReqIn+c.stunRespIn+c.stunRespOut+c.stunOtherIn > 0 {
		parts = append(parts, fmt.Sprintf("STUN binding requests out %d (USE-CANDIDATE %d, %d unread), answers in %d, requests in %d, answers out %d, other in %d",
			c.stunReqOut, c.stunUCOut, c.stunUCUnknown, c.stunRespIn, c.stunReqIn, c.stunRespOut, c.stunOtherIn))
	}
	if c.dtlsIn+c.dtlsOut > 0 {
		parts = append(parts, fmt.Sprintf("DTLS in %d out %d", c.dtlsIn, c.dtlsOut))
	}
	if c.turnIn+c.turnOut > 0 {
		parts = append(parts, fmt.Sprintf("TURN ChannelData in %d out %d", c.turnIn, c.turnOut))
	}
	for dir, name := range []string{"in", "out"} {
		if c.appRec[dir]+c.otherRec[dir] == 0 {
			continue
		}
		mean := 0
		if c.appRec[dir] > 0 {
			mean = c.appBytes[dir] / c.appRec[dir]
		}
		parts = append(parts, fmt.Sprintf("DTLS records %s: %d application data%s, %d bytes%s, mean %d, largest %d, %d of 1000 bytes or more; %d other",
			name, c.appRec[dir], rate(c.appRec[dir]), c.appBytes[dir], rate(c.appBytes[dir]), mean, c.appMax[dir],
			c.appBig[dir], c.otherRec[dir]))
	}
	ssrcs := make([]uint32, 0, len(c.rx))
	for s := range c.rx {
		ssrcs = append(ssrcs, s)
	}
	sort.Slice(ssrcs, func(i, j int) bool { return ssrcs[i] < ssrcs[j] })
	for _, s := range ssrcs {
		r := c.rx[s]
		pts := make([]int, 0, len(r.pts))
		for pt := range r.pts {
			pts = append(pts, int(pt))
		}
		sort.Ints(pts)
		ptList := make([]string, 0, len(pts))
		for _, pt := range pts {
			ptList = append(ptList, fmt.Sprintf("%d:%d", pt, r.pts[uint8(pt)]))
		}
		adv := int(r.max - r.first + 1)
		parts = append(parts, fmt.Sprintf("rx ssrc %d pt %s: %d packets%s %d bytes%s, numbers advanced %d%s, %d gaps, %d late, %d seq steps, %d ts steps",
			s, strings.Join(ptList, ","), r.packets, rate(r.packets), r.bytes, rate(r.bytes), adv, rate(adv),
			r.gaps, r.late, r.seqSteps, r.tsSteps))
	}
	if c.numbers > 0 {
		adv := int(c.twcc.max - c.twcc.first + 1)
		parts = append(parts, fmt.Sprintf("rx %d transport-wide numbers%s, advanced %d%s, %d skipped, %d late",
			c.numbers, rate(c.numbers), adv, rate(adv), c.skipped, c.numbersLate))
	}
	if c.rtpOut > 0 {
		parts = append(parts, fmt.Sprintf("tx %d RTP%s", c.rtpOut, rate(c.rtpOut)))
	}
	for _, x := range []struct {
		dir string
		m   map[string]int
	}{{"tx", c.rtcpOut}, {"rx", c.rtcpIn}} {
		if len(x.m) == 0 {
			continue
		}
		names := make([]string, 0, len(x.m))
		for n := range x.m {
			names = append(names, n)
		}
		sort.Strings(names)
		kinds := make([]string, 0, len(names))
		for _, n := range names {
			kinds = append(kinds, fmt.Sprintf("%s %d", n, x.m[n]))
		}
		parts = append(parts, x.dir+" RTCP datagrams by first packet: "+strings.Join(kinds, ", "))
	}
	if len(c.srIn) > 0 {
		ss := make([]uint32, 0, len(c.srIn))
		for s := range c.srIn {
			ss = append(ss, s)
		}
		sort.Slice(ss, func(i, j int) bool { return ss[i] < ss[j] })
		var l []string
		for _, s := range ss {
			l = append(l, fmt.Sprintf("%d: %d", s, c.srIn[s]))
		}
		parts = append(parts, "rx SRs by sender ssrc "+strings.Join(l, ", "))
	}
	return strings.Join(parts, "; ")
}

func lastLines(b []byte, n int) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}
