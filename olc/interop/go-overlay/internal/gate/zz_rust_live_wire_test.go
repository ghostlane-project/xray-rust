// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the VK S2 diagnosis's
// A/B. The live step counts what every local UDP socket received and sent
// off a packet capture (tcpdump through sudo, as a CI runner allows), so the
// Go client and the Rust client, one after the other in the same room, are
// read the same way: SRTP keeps an RTP header and the first RTCP header of a
// datagram in the clear. Per local port and 10 s: RTP received by SSRC and
// payload type with its sequence gaps and timestamp steps, the transport-wide
// numbers received and skipped, RTP sent, and the RTCP datagrams sent by the
// type of their first packet. No address is written, only local ports. The
// capture is deleted once read.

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

// liveAB turns the A/B on for the vkcalls live step (a diagnosis branch).
const liveAB = true

// wireClient logs when each start and stop of its client happens, so the
// wire's ports and buckets can be told apart; verbose turns the engine's own
// debug lines on for the first engineVerboseFor of each start (the Go client
// runs in this process; pion's own trace and debug lines are left out).
type wireClient struct {
	Client
	logf    func(string, ...any)
	verbose bool
}

const engineVerboseFor = 20 * time.Second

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
	cmd := exec.Command("sudo", "-n", "tcpdump", "-i", "any", "-s", "128", "-U", "-n", "-Z", "root", "-w", pcap,
		"udp and not net 127.0.0.0/8")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		logf("wire: no capture: %v", err)
		return func() {}
	}
	logf("wire: capturing UDP (tcpdump pid %d)", cmd.Process.Pid)
	return func() {
		// sudo hands the signal on to tcpdump, which flushes and ends.
		_ = cmd.Process.Signal(os.Interrupt)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = exec.Command("sudo", "-n", "pkill", "-INT", "-f", "tcpdump -i any -s 128").Run()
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

// wireSSRC is one received SSRC's counts in a bucket.
type wireSSRC struct {
	packets, gaps, late, tsSteps, seqSteps int
	pts                                    map[uint8]int
}

// wireCounts is one local port's bucket.
type wireCounts struct {
	rx                   map[uint32]*wireSSRC
	numbers, skipped     int
	numbersLate, rtpSent int
	rtcp                 map[string]int
}

func newWireCounts() *wireCounts {
	return &wireCounts{rx: map[uint32]*wireSSRC{}, rtcp: map[string]int{}}
}

// wirePort is one local port: its buckets and the running state.
type wirePort struct {
	buckets  map[int64]*wireCounts
	all      *wireCounts
	maxTWCC  int64
	lastSeq  map[uint32]int64
	lastTS   map[uint32]uint32
	haveTWCC bool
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
	local := localIPs()
	ports := map[uint16]*wirePort{}
	var rh [16]byte
	buf := make([]byte, 1<<16)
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
		at := time.Unix(int64(sec), int64(frac)*1000)
		if nano {
			at = time.Unix(int64(sec), int64(frac))
		}
		wirePacket(ports, local, link, buf[:incl], at)
	}
	return wireLines(ports), nil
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

// wirePacket counts one captured frame.
func wirePacket(ports map[uint16]*wirePort, local map[string]bool, link uint32, d []byte, at time.Time) {
	var ip []byte
	switch link {
	case 113: // LINUX_SLL
		if len(d) < 16 || binary.BigEndian.Uint16(d[14:16]) != 0x0800 {
			return
		}
		ip = d[16:]
	case 276: // LINUX_SLL2
		if len(d) < 20 || binary.BigEndian.Uint16(d[0:2]) != 0x0800 {
			return
		}
		ip = d[20:]
	case 1: // Ethernet
		if len(d) < 14 || binary.BigEndian.Uint16(d[12:14]) != 0x0800 {
			return
		}
		ip = d[14:]
	default:
		return
	}
	if len(ip) < 20 || ip[0]>>4 != 4 || ip[9] != 17 {
		return
	}
	ihl := int(ip[0]&0x0f) * 4
	if len(ip) < ihl+8 {
		return
	}
	src, dst := net.IP(ip[12:16]).String(), net.IP(ip[16:20]).String()
	udp := ip[ihl:]
	sport, dport := binary.BigEndian.Uint16(udp[0:2]), binary.BigEndian.Uint16(udp[2:4])
	payload := udp[8:]
	out := local[src] && !local[dst]
	in := local[dst] && !local[src]
	if !out && !in {
		return
	}
	port := dport
	if out {
		port = sport
	}
	// TURN ChannelData: a four-byte header before the datagram it relays.
	if len(payload) >= 4 && payload[0] >= 0x40 && payload[0] <= 0x4f {
		payload = payload[4:]
	}
	if len(payload) < 12 || payload[0]>>6 != 2 {
		return
	}
	p := ports[port]
	if p == nil {
		p = &wirePort{buckets: map[int64]*wireCounts{}, all: newWireCounts(),
			lastSeq: map[uint32]int64{}, lastTS: map[uint32]uint32{}}
		ports[port] = p
	}
	key := at.Truncate(wireBucket).Unix()
	b := p.buckets[key]
	if b == nil {
		b = newWireCounts()
		p.buckets[key] = b
	}
	if payload[1] >= 192 && payload[1] <= 223 {
		if out {
			name := rtcpName(payload[1], payload[0]&0x1f)
			b.rtcp[name]++
			p.all.rtcp[name]++
		}
		return
	}
	if out {
		b.rtpSent++
		p.all.rtpSent++
		return
	}
	wireRTP(p, b, payload)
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

// wireRTP counts one received RTP header in its port's bucket and in all.
func wireRTP(p *wirePort, b *wireCounts, d []byte) {
	pt := d[1] & 0x7f
	seq := binary.BigEndian.Uint16(d[2:4])
	ts := binary.BigEndian.Uint32(d[4:8])
	ssrc := binary.BigEndian.Uint32(d[8:12])
	for _, c := range []*wireCounts{b, p.all} {
		s := c.rx[ssrc]
		if s == nil {
			s = &wireSSRC{pts: map[uint8]int{}}
			c.rx[ssrc] = s
		}
		s.packets++
		s.pts[pt]++
	}
	// Sequence gaps and steps, by the SSRC's extended number.
	ext := int64(seq)
	if last, ok := p.lastSeq[ssrc]; ok {
		ext = nearest16(last, seq)
		d := ext - last
		step := d > 1000 || d < -1000
		ts0 := p.lastTS[ssrc]
		tsStep := min(ts-ts0, ts0-ts) > 900_000
		for _, c := range []*wireCounts{b, p.all} {
			s := c.rx[ssrc]
			switch {
			case step:
				s.seqSteps++
			case d > 1:
				s.gaps += int(d - 1)
			case d <= 0:
				s.late++
			}
			if tsStep {
				s.tsSteps++
			}
		}
		if d > 0 || step {
			p.lastSeq[ssrc] = ext
		}
	} else {
		p.lastSeq[ssrc] = ext
	}
	p.lastTS[ssrc] = ts
	// The transport-wide number.
	n, ok := twccNumber(d)
	if !ok {
		return
	}
	ext = int64(n)
	if p.haveTWCC {
		ext = nearest16(p.maxTWCC, n)
	}
	for _, c := range []*wireCounts{b, p.all} {
		c.numbers++
		switch {
		case !p.haveTWCC:
		case ext > p.maxTWCC:
			c.skipped += int(ext - p.maxTWCC - 1)
		default:
			c.numbersLate++
		}
	}
	if !p.haveTWCC || ext > p.maxTWCC {
		p.maxTWCC, p.haveTWCC = ext, true
	}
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

// wireLines is the summary: per local port, each bucket and then in all.
func wireLines(ports map[uint16]*wirePort) []string {
	keys := make([]int, 0, len(ports))
	for k := range ports {
		keys = append(keys, int(k))
	}
	sort.Ints(keys)
	var out []string
	for _, k := range keys {
		p := ports[uint16(k)]
		times := make([]int64, 0, len(p.buckets))
		for t := range p.buckets {
			times = append(times, t)
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		for _, t := range times {
			at := time.Unix(t, 0).UTC().Format("15:04:05")
			out = append(out, fmt.Sprintf("port %d %s %s", k, at, describeWire(p.buckets[t])))
		}
		out = append(out, fmt.Sprintf("port %d in all: %s", k, describeWire(p.all)))
	}
	return out
}

func describeWire(c *wireCounts) string {
	ssrcs := make([]uint32, 0, len(c.rx))
	for s := range c.rx {
		ssrcs = append(ssrcs, s)
	}
	sort.Slice(ssrcs, func(i, j int) bool { return ssrcs[i] < ssrcs[j] })
	var parts []string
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
		parts = append(parts, fmt.Sprintf("rx ssrc %d pt %s: %d packets, %d seq gaps, %d late, %d seq steps, %d ts steps",
			s, strings.Join(ptList, ","), r.packets, r.gaps, r.late, r.seqSteps, r.tsSteps))
	}
	if c.numbers > 0 {
		parts = append(parts, fmt.Sprintf("rx %d transport-wide numbers, %d skipped, %d late", c.numbers, c.skipped, c.numbersLate))
	}
	if c.rtpSent > 0 {
		parts = append(parts, fmt.Sprintf("tx %d RTP", c.rtpSent))
	}
	if len(c.rtcp) > 0 {
		names := make([]string, 0, len(c.rtcp))
		for n := range c.rtcp {
			names = append(names, n)
		}
		sort.Strings(names)
		kinds := make([]string, 0, len(names))
		for _, n := range names {
			kinds = append(kinds, fmt.Sprintf("%s %d", n, c.rtcp[n]))
		}
		parts = append(parts, "tx RTCP datagrams by first packet: "+strings.Join(kinds, ", "))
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
