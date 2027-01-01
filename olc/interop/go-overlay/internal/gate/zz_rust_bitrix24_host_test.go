// Copyright 2026 the Ghostlane authors. Licensed under the Apache License 2.0.
//
// An overlay file (olc/interop in the xray-rust fork): the Bitrix24 cells of
// the Rust client, for the live step (bitrix24-live.sh) and the fake gate.
// The engine's S9 (the host leaves and returns, five times) and S10 (ten
// guests at once) apply to the cli flavour alone, their guests being cli or
// Go clients. Here they are the pinned runS9 and runS10 with the Rust client
// as the guest: the cell's client in S9, and ten more Rust clients in S10.
// The ids stay S9 and S10, so the engine's own rules judge them.

package gate

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// liveProvider holds the providers TestGateRustLive runs, and the one
// transport of those that have one.
func liveProvider(provider, transports string) error {
	switch provider {
	case providerSaluteJazz, providerBitrix24:
		if transports != transportData {
			return fmt.Errorf("the live rust step runs %s over datachannel alone: -olcrtc.gate-transports=%s",
				provider, transports)
		}
	case providerTelemost:
		if transports != transportVP8 {
			return fmt.Errorf("the live rust step runs %s over vp8channel alone: -olcrtc.gate-transports=%s",
				provider, transports)
		}
	case "jitsi", "mtslink", "vkcalls", "dion", providerKtalk, providerVkTeams:
	default:
		return fmt.Errorf("the live rust step runs salutejazz, jitsi, telemost, mtslink, vkcalls, vkteams, dion, ktalk or bitrix24: "+
			"-olcrtc.gate-providers=%s", provider)
	}
	return nil
}

// bitrix24RustCells is the registry of the Bitrix24 live step: S0-S5 as the
// other carriers run them, S7 over the Rust client's own process, and S9 and
// S10 with Rust guests. guest is the client S10 starts ten of; restart is
// S9's server restart where the runner has none of its own (nil: the
// runner's, which a local target has).
func bitrix24RustCells(all []Scenario, guest rustClient,
	restart func(context.Context, Endpoint) (time.Time, error),
) []Scenario {
	out := rtcScenarios(all)
	for _, s := range all {
		switch s.ID {
		case "S7":
			s = interopS7(s)
			s.Applies = always
		case "S9", idTenGuests:
			s = rustHostScenario(s, guest, restart)
		default:
			continue
		}
		out = append(out, s)
	}
	return out
}

// rustHostScenario is S9 or S10 for the rust flavour.
func rustHostScenario(s Scenario, guest rustClient,
	restart func(context.Context, Endpoint) (time.Time, error),
) Scenario {
	s.Applies = func(_ Target, p Pair, client string) bool {
		return p == Pair{providerBitrix24, transportData} && client == rustFlavour
	}
	run := s.Run
	s.Run = func(ctx context.Context, env *Env) (Metrics, error) {
		extra, again := env.ExtraClient, env.RestartServer
		defer func() { env.ExtraClient, env.RestartServer = extra, again }()
		env.ExtraClient = func(ctx context.Context, ep Endpoint, name string) (*Tunnel, string, error) {
			tun, err := rustGuest(guest, name).Start(ctx, ep)
			return tun, "", err
		}
		if restart != nil {
			env.RestartServer = func(ctx context.Context) (time.Time, error) { return restart(ctx, env.Endpoint) }
		}
		return run(ctx, env)
	}
	return s
}

// rustGuest is c under a device id of its own.
func rustGuest(c rustClient, name string) rustClient {
	extra := c.extra
	c.extra = func(cfg *rustConfig) {
		if extra != nil {
			extra(cfg)
		}
		cfg.DeviceID = "gate-" + name
	}
	return c
}

// onlyScenarios is reg cut to the ids the list names; an empty list keeps all.
func onlyScenarios(reg []Scenario, list string) []Scenario {
	if list == "" {
		return reg
	}
	want := splitList(list)
	return slices.DeleteFunc(slices.Clone(reg), func(s Scenario) bool { return !slices.Contains(want, s.ID) })
}
