package uecontext

import (
	"net"
	"sort"

	"github.com/vectorcore/mme/internal/gateway"
)

// SubscriberAPNConfigsFromProfile converts the APN configurations of an S6a
// subscriber profile (ULA, IDR) into the per-UE stored form. It returns nil
// for a nil or empty profile.
func SubscriberAPNConfigsFromProfile(profile *gateway.SubscriberProfile) map[string]SubscriberAPNConfig {
	if profile == nil || len(profile.APNs) == 0 {
		return nil
	}
	out := make(map[string]SubscriberAPNConfig, len(profile.APNs))
	for name, cfg := range profile.APNs {
		out[name] = SubscriberAPNConfig{
			ContextIdentifier:       cfg.ContextIdentifier,
			ServiceSelection:        cfg.ServiceSelection,
			MIPHomeAgentAddresses:   cloneIPs(cfg.MIPHomeAgentAddresses),
			MIPHomeAgentHost:        cfg.MIPHomeAgentHost,
			MIPHomeAgentRealm:       cfg.MIPHomeAgentRealm,
			APNOIReplacement:        cfg.APNOIReplacement,
			PDNGWAllocationType:     cloneInt32Ptr(cfg.PDNGWAllocationType),
			PDNType:                 cfg.PDNType,
			PDNTypePolicy:           cfg.PDNTypePolicy,
			QCI:                     cfg.QCI,
			ARPPriority:             cfg.ARPPriority,
			PreemptionCapability:    cfg.PreemptionCapability,
			PreemptionVulnerability: cfg.PreemptionVulnerability,
			APNAMBRDown:             cfg.APNAMBRDown,
			APNAMBRUp:               cfg.APNAMBRUp,
		}
	}
	return out
}

// MergeSubscriberAPNConfigs applies APN configurations received in an Insert
// Subscriber Data Request (TS 29.272 §5.2.2.1.2, §7.3.33
// All-APN-Configurations-Included-Indicator):
//   - allIncluded (All_APN_CONFIGURATIONS_INCLUDED): received replaces every
//     stored APN configuration;
//   - otherwise (MODIFIED_ADDED_APN_CONFIGURATIONS_INCLUDED): each received
//     configuration replaces the stored one with the same Context-Identifier
//     (or, without one, the same APN) and is added if there is none.
//
// The stored map is not modified; the result is a new map.
func MergeSubscriberAPNConfigs(stored, received map[string]SubscriberAPNConfig, allIncluded bool) map[string]SubscriberAPNConfig {
	if allIncluded {
		out := make(map[string]SubscriberAPNConfig, len(received))
		for name, cfg := range received {
			out[name] = cfg
		}
		return out
	}
	out := make(map[string]SubscriberAPNConfig, len(stored)+len(received))
	for name, cfg := range stored {
		out[name] = cfg
	}
	for name, cfg := range received {
		if cfg.ContextIdentifier != 0 {
			for oldName, old := range out {
				if old.ContextIdentifier == cfg.ContextIdentifier {
					delete(out, oldName)
				}
			}
		}
		out[name] = cfg
	}
	return out
}

// SubscriberAPNNames returns the sorted APN names of configs.
func SubscriberAPNNames(configs map[string]SubscriberAPNConfig) []string {
	if len(configs) == 0 {
		return nil
	}
	names := make([]string, 0, len(configs))
	for name := range configs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func cloneInt32Ptr(v *int32) *int32 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func cloneIPs(ips []net.IP) []net.IP {
	if len(ips) == 0 {
		return nil
	}
	out := make([]net.IP, len(ips))
	for i, ip := range ips {
		out[i] = append(net.IP(nil), ip...)
	}
	return out
}
