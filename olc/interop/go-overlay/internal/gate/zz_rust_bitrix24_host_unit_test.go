// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): what the Bitrix24 live
// step plans, held without a client or a service.

package gate

import (
	"slices"
	"testing"
)

func TestBitrix24LiveRunsTheseCells(t *testing.T) {
	registryMu.Lock()
	all := slices.Clone(registry)
	registryMu.Unlock()
	cells := bitrix24RustCells(all, rustClient{}, nil)
	ids := func(reg []Scenario) (out []string) {
		for _, s := range reg {
			out = append(out, s.ID)
		}
		return out
	}
	want := []string{"S0", "S1", "S2", "S3", "S4", "S5", "S7", "S9", "S10"}
	if got := ids(cells); !slices.Equal(got, want) {
		t.Fatalf("cells = %v, want %v", got, want)
	}
	local := bitrixTarget(t, "https://acme.bitrix24.ru/video/abcd1234")
	pair := Pair{providerBitrix24, transportData}
	for _, s := range cells {
		if !s.Applies(local, pair, rustFlavour) {
			t.Errorf("%s does not apply to the rust client", s.ID)
		}
		if (s.ID == "S9" || s.ID == "S10") && s.Applies(local, pair, cliFlavour) {
			t.Errorf("%s applies to the cli client", s.ID)
		}
	}
	if got := ids(onlyScenarios(cells, "S0,S10")); !slices.Equal(got, []string{"S0", "S10"}) {
		t.Errorf("a list of two keeps %v", got)
	}
	if len(onlyScenarios(cells, "")) != len(want) {
		t.Error("an empty list cut the cells")
	}
}

func TestBitrix24LiveIsDatachannelAlone(t *testing.T) {
	if err := liveProvider(providerBitrix24, transportData); err != nil {
		t.Errorf("bitrix24 over datachannel was refused: %v", err)
	}
	if liveProvider(providerBitrix24, transportVP8) == nil {
		t.Error("bitrix24 over vp8channel was accepted")
	}
	if liveProvider(providerWBStream, transportVP8) == nil {
		t.Error("a provider the step does not run was accepted")
	}
}

func TestTelemostLiveIsVP8Alone(t *testing.T) {
	if err := liveProvider(providerTelemost, transportVP8); err != nil {
		t.Errorf("telemost over vp8channel was refused: %v", err)
	}
	if liveProvider(providerTelemost, transportData) == nil {
		t.Error("telemost over datachannel was accepted")
	}
}

func TestTheLiveStepRunsVkTeams(t *testing.T) {
	if err := liveProvider(providerVkTeams, transportVP8); err != nil {
		t.Errorf("vkteams over vp8channel was refused: %v", err)
	}
}

func TestARustGuestHasADeviceOfItsOwn(t *testing.T) {
	base := rustClient{extra: func(cfg *rustConfig) { cfg.Provider, cfg.DeviceID = providerBitrix24, "gate-rust" }}
	var cfg rustConfig
	rustGuest(base, "guest-3").extra(&cfg)
	if cfg.Provider != providerBitrix24 || cfg.DeviceID != "gate-guest-3" {
		t.Errorf("guest config = %q %q", cfg.Provider, cfg.DeviceID)
	}
}
