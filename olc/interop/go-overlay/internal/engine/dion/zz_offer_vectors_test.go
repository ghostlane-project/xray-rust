//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// The offer vector of the Rust port (olc/olc-dion): the offer the engine posts
// at a join, with what is random in it named. Called from TestZZVectors. The
// masker is the one of the MTS Link generator (internal/engine/mtslink).

package dion

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/openlibrecommunity/olcrtc/internal/zzvectors"
)

var (
	zzOrigin = regexp.MustCompile(`^o=(\S+) (\d+) (\d+) (IN IP4 \S+)$`)
	zzFinger = regexp.MustCompile(`^a=fingerprint:(\S+) (\S+)$`)
	zzUfrag  = regexp.MustCompile(`^a=ice-ufrag:(\S+)$`)
	zzPwd    = regexp.MustCompile(`^a=ice-pwd:(\S+)$`)
	zzFID    = regexp.MustCompile(`^a=ssrc-group:FID (\d+) (\d+)$`)
	zzSSRC   = regexp.MustCompile(`^a=ssrc:(\d+) (cname|msid|mslabel|label):(.+)$`)
	zzMsid   = regexp.MustCompile(`^a=msid:(\S+) (\S+)$`)
)

// zzMasker names what is random in one offer. A value met twice gets one
// name, so the names also say which fields are equal.
type zzMasker struct {
	byValue map[string]string
	counts  map[string]int
	order   []string
	values  map[string]string
}

func (m *zzMasker) name(kind, value string) string {
	key := kind + "\x00" + value
	if name, ok := m.byValue[key]; ok {
		return name
	}
	name := fmt.Sprintf("<%s-%d>", kind, m.counts[kind])
	m.counts[kind]++
	m.byValue[key] = name
	m.order = append(m.order, name)
	m.values[name] = value
	return name
}

// id names a cname, stream or track id: the engine's own track ids (the
// stream olcrtc and the track video) are fixed words and stay.
func (m *zzMasker) id(value string) string {
	if value == "olcrtc" || value == "video" {
		return value
	}
	return m.name("id", value)
}

func (m *zzMasker) ids(values string) string {
	words := strings.Split(values, " ")
	for i, w := range words {
		words[i] = m.id(w)
	}
	return strings.Join(words, " ")
}

func zzMaskOffer(t *testing.T, sdp string) ([]string, *zzMasker) {
	t.Helper()
	m := &zzMasker{byValue: map[string]string{}, counts: map[string]int{}, values: map[string]string{}}
	lines := strings.Split(sdp, "\r\n")
	for i, line := range lines {
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("offer line %q: a line end that is not CRLF", line)
		}
		if sub := zzOrigin.FindStringSubmatch(line); sub != nil {
			lines[i] = "o=" + sub[1] + " " + m.name("session-id", sub[2]) + " " + m.name("session-version", sub[3]) + " " + sub[4]
		} else if sub = zzFinger.FindStringSubmatch(line); sub != nil {
			lines[i] = "a=fingerprint:" + sub[1] + " " + m.name("fingerprint", sub[2])
		} else if sub = zzUfrag.FindStringSubmatch(line); sub != nil {
			lines[i] = "a=ice-ufrag:" + m.name("ice-ufrag", sub[1])
		} else if sub = zzPwd.FindStringSubmatch(line); sub != nil {
			lines[i] = "a=ice-pwd:" + m.name("ice-pwd", sub[1])
		} else if sub = zzFID.FindStringSubmatch(line); sub != nil {
			lines[i] = "a=ssrc-group:FID " + m.name("ssrc", sub[1]) + " " + m.name("ssrc", sub[2])
		} else if sub = zzSSRC.FindStringSubmatch(line); sub != nil {
			lines[i] = "a=ssrc:" + m.name("ssrc", sub[1]) + " " + sub[2] + ":" + m.ids(sub[3])
		} else if sub = zzMsid.FindStringSubmatch(line); sub != nil {
			lines[i] = "a=msid:" + m.ids(sub[1]+" "+sub[2])
		} else if strings.HasPrefix(line, "o=") || strings.Contains(line, "ssrc") || strings.Contains(line, "msid:") ||
			strings.Contains(line, "fingerprint") || strings.Contains(line, "ice-ufrag") || strings.Contains(line, "ice-pwd") ||
			strings.Contains(line, "candidate") {
			t.Fatalf("offer line %q: a form this generator does not know", line)
		}
	}
	return lines, m
}

// zzSortExtmap sorts every run of a=extmap lines.
func zzSortExtmap(lines []string) []string {
	out := append([]string(nil), lines...)
	for i := 0; i < len(out); {
		j := i
		for j < len(out) && strings.HasPrefix(out[j], "a=extmap:") {
			j++
		}
		if j > i+1 {
			sort.Strings(out[i:j])
		}
		if j == i {
			j++
		}
		i = j
	}
	return out
}

type zzOfferFile struct {
	Note      string `json:"note"`
	Samples   int    `json:"samples"`
	LineOrder string `json:"line_order"`
	LineEnd   string `json:"line_end"`
	// Sections is the kind and direction of every m-line, in order.
	Sections []string `json:"sections"`
	// Placeholders are the random fields in the order offer.sdp first names them.
	Placeholders []string `json:"placeholders"`
	// Frame is the sdp_offer frame's params, the offer decoded, its text <offer.sdp>.
	Frame map[string]any `json:"frame_params"`
}

const zzOfferSamples = 8

func zzOffer(t *testing.T) {
	t.Helper()
	fast(t)
	var raw []string
	var masked [][]string
	var maskers []*zzMasker
	var params map[string]any
	for range zzOfferSamples {
		f := newFakeDion(t)
		s, _ := newSession(t, f.config(false))
		connect(t, s)
		f.mu.Lock()
		offer := f.offers[0]
		f.mu.Unlock()
		lines, m := zzMaskOffer(t, offer)
		raw = append(raw, offer)
		masked = append(masked, lines)
		maskers = append(maskers, m)
		if params == nil {
			var p map[string]any
			if err := json.Unmarshal(f.all(methodSDPOffer)[0].params, &p); err != nil {
				t.Fatal(err)
			}
			var env sdpEnvelope
			enc, _ := p["offer"].(string)
			if err := zipDecode(enc, &env); err != nil {
				t.Fatal(err)
			}
			if env.Type != "offer" || env.SDP != offer {
				t.Fatalf("the frame's envelope is not the offer: %q", env.Type)
			}
			p["offer"] = map[string]any{"type": env.Type, "sdp": "<offer.sdp>"}
			params = p
		}
	}
	same := func(of [][]string) bool {
		for _, lines := range of[1:] {
			if strings.Join(lines, "\r\n") != strings.Join(of[0], "\r\n") {
				return false
			}
		}
		return true
	}
	order := fmt.Sprintf("the same in all %d offers", zzOfferSamples)
	if !same(masked) {
		for i := range masked {
			masked[i] = zzSortExtmap(masked[i])
		}
		if !same(masked) {
			t.Fatalf("the offers differ beyond what is named; offer 0:\n%s", raw[0])
		}
		order = "the a=extmap lines of a section change order from offer to offer; offer.sdp holds each run of them sorted bytewise"
	}
	file := zzOfferFile{
		Note: "offer.sdp is the offer the engine posts at a join (CreateOffer's text, before any candidate) with the camera " +
			"track (stream olcrtc, track video) added. Every field that differs between two offers is replaced by a name in " +
			"angle brackets; the rest is byte for byte what pion wrote. frame_params is the sdp_offer frame's params.",
		Samples: zzOfferSamples, LineOrder: order, LineEnd: "CRLF, the last line included",
		Sections: mediaSections(raw[0]), Frame: params,
	}
	if !strings.HasSuffix(raw[0], "\r\n") {
		file.LineEnd = "CRLF, none behind the last line"
	}
	for _, name := range maskers[0].order {
		for i, m := range maskers {
			if _, ok := m.values[name]; !ok || len(m.order) != len(maskers[0].order) {
				t.Fatalf("offer %d names other fields than offer 0 (%s)", i, name)
			}
		}
		if strings.HasPrefix(name, "<session-id-") || strings.HasPrefix(name, "<session-version-") || strings.HasPrefix(name, "<ssrc-") {
			for _, m := range maskers {
				if _, err := strconv.ParseUint(m.values[name], 10, 64); err != nil {
					t.Fatalf("%s: %q is not a number", name, m.values[name])
				}
			}
		}
		file.Placeholders = append(file.Placeholders, name)
	}
	zzvectors.WriteRaw(t, "dion/offer.sdp", []byte(strings.Join(masked[0], "\r\n")))
	zzvectors.WriteEngine(t, "dion/offer.json", zzGenerator,
		[]string{
			"internal/engine/dion/offer.go:20-175 (the layout, the channels, the offer)",
			"internal/engine/dion/dion.go:205-255 (the codecs)",
			"github.com/pion/webrtc/v4",
		}, file)
}
