//go:build olcrtc_interop

// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the fidelity of each
// flavour's transport-wide feedback in the vkfake gate, cell by cell. The
// fake (engine/vkcalls/zz_fake_twcc_test.go) keeps, per leg, buckets of what
// the leg's feedback said against when the fake wrote each packet; the gate
// keeps when each cell ran and sums the buckets of the flavour's legs
// inside it. It judges nothing: it says.

package gate

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// vkTWCC is one bucket of a leg's feedback record (FakeVKTWCC).
type vkTWCC struct {
	Unix        int64 `json:"unix"`
	Feedback    int   `json:"feedback"`
	FbGaps      int   `json:"fb_gaps"`
	FbGapSumUS  int64 `json:"fb_gap_sum_us"`
	FbGap       []int `json:"fb_gap"`
	Received    int   `json:"received"`
	Missing     int   `json:"missing"`
	Unnamed     int   `json:"unnamed"`
	Pairs       int   `json:"pairs"`
	AbsSumUS    int64 `json:"abs_sum_us"`
	SignedSumUS int64 `json:"signed_sum_us"`
	Zero        int   `json:"zero"`
	Abs         []int `json:"abs"`
	// The fake's padding-only probes (OLC_FAKE_VK_PROBE): sent, and what
	// the feedback said of them.
	Probes       int `json:"probes"`
	ProbeAcked   int `json:"probe_acked"`
	ProbeMissing int `json:"probe_missing"`
}

const (
	// vkTWCCStepUS and vkFbStepMS are the steps of the fake's two
	// histograms (fakeVKTWCCStepUS, fakeVKFbStep).
	vkTWCCStepUS = 250
	vkFbStepMS   = 10
)

// vkCellSpans is when each cell of the run began and ended, by its name
// (provider/transport/flavour/scenario).
type vkCellSpans struct {
	mu    sync.Mutex
	spans map[string][2]time.Time
}

func (c *vkCellSpans) run(name string, cell func() error) error {
	start := time.Now()
	err := cell()
	c.mu.Lock()
	if c.spans == nil {
		c.spans = map[string][2]time.Time{}
	}
	c.spans[name] = [2]time.Time{start, time.Now()}
	c.mu.Unlock()
	return err
}

// histP95 is the upper edge of the bin the 95th percentile falls in, said as
// text; the last bin holds everything from its lower edge up.
func histP95(hist []int, step, scale float64) string {
	v, last := histP95Bin(hist, step)
	if last {
		return fmt.Sprintf("> %.2f", float64(len(hist)-1)*step/scale)
	}
	return fmt.Sprintf("<= %.2f", v/scale)
}

func histP95Bin(hist []int, step float64) (float64, bool) {
	total := 0
	for _, n := range hist {
		total += n
	}
	if total == 0 {
		return 0, false
	}
	want := (total*95 + 99) / 100
	seen := 0
	for i, n := range hist {
		seen += n
		if seen >= want {
			return float64(i+1) * step, i == len(hist)-1
		}
	}
	return float64(len(hist)) * step, true
}

// logTWCCFidelity says, for each flavour and each of its cells, how its
// legs' feedback reported what the fake sent them.
func logTWCCFidelity(logf func(string, ...any), ended []vkFakeEnd, spans *vkCellSpans, flavours []string) {
	spans.mu.Lock()
	names := make(map[string][2]time.Time, len(spans.spans))
	for k, v := range spans.spans {
		names[k] = v
	}
	spans.mu.Unlock()
	for _, flavour := range flavours {
		for _, scenario := range []string{"S0", "S1", "S2", "S3"} {
			var span [2]time.Time
			found := false
			for name, s := range names {
				parts := strings.Split(name, "/")
				if len(parts) >= 2 && parts[len(parts)-2] == flavour && parts[len(parts)-1] == scenario {
					span, found = s, true
				}
			}
			if !found {
				continue
			}
			var sum vkTWCC
			sum.FbGap = make([]int, 0)
			sum.Abs = make([]int, 0)
			for _, e := range ended {
				for _, leg := range e.state.Legs {
					if leg.Role != flavour {
						continue
					}
					for _, b := range leg.TWCC {
						if b.Unix < span[0].Unix() || b.Unix >= span[1].Unix() {
							continue
						}
						sum.Feedback += b.Feedback
						sum.FbGaps += b.FbGaps
						sum.FbGapSumUS += b.FbGapSumUS
						sum.Received += b.Received
						sum.Missing += b.Missing
						sum.Unnamed += b.Unnamed
						sum.Pairs += b.Pairs
						sum.AbsSumUS += b.AbsSumUS
						sum.SignedSumUS += b.SignedSumUS
						sum.Zero += b.Zero
						sum.Probes += b.Probes
						sum.ProbeAcked += b.ProbeAcked
						sum.ProbeMissing += b.ProbeMissing
						sum.FbGap = addHist(sum.FbGap, b.FbGap)
						sum.Abs = addHist(sum.Abs, b.Abs)
					}
				}
			}
			logf("feedback fidelity %s/%s: %s", flavour, scenario, describeTWCC(sum, span[1].Sub(span[0])))
		}
	}
}

func addHist(into, from []int) []int {
	for len(into) < len(from) {
		into = append(into, 0)
	}
	for i, n := range from {
		into[i] += n
	}
	return into
}

func describeTWCC(s vkTWCC, took time.Duration) string {
	probes := ""
	if s.Probes > 0 {
		probes = fmt.Sprintf("; padding probes: %d sent, the feedback said %d received and %d missing, %d it never named",
			s.Probes, s.ProbeAcked, s.ProbeMissing, max(0, s.Probes-s.ProbeAcked-s.ProbeMissing))
	}
	if s.Pairs == 0 {
		return fmt.Sprintf("no packet pairs reported in %s (%d feedback packets)%s", took.Round(time.Second), s.Feedback, probes)
	}
	gapMean := 0.0
	if s.FbGaps > 0 {
		gapMean = float64(s.FbGapSumUS) / float64(s.FbGaps) / 1000
	}
	return fmt.Sprintf("|arrival delta - send delta| mean %.2f ms, p95 %s ms; signed mean %+.3f ms; "+
		"zero arrival deltas %.1f%% of %d pairs; %d feedback packets in %s, interval mean %.1f ms, p95 %s ms; "+
		"%d reported received, %d reported missing, %d between two feedbacks never named",
		float64(s.AbsSumUS)/float64(s.Pairs)/1000, histP95(s.Abs, vkTWCCStepUS, 1000),
		float64(s.SignedSumUS)/float64(s.Pairs)/1000,
		100*float64(s.Zero)/float64(s.Pairs), s.Pairs, s.Feedback, took.Round(time.Second),
		gapMean, histP95(s.FbGap, vkFbStepMS, 1), s.Received, s.Missing, s.Unnamed) + probes
}
