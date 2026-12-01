package gateway

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
)

// staticOnlyConfig selects PGWs without DNS: HSS PGW, then the static
// pgw_address fallback.
func staticOnlyConfig(preferS6A, requireForHandover bool) config.Config {
	return config.Config{
		NF: config.NFConfig{MCC: "311", MNC: "435"},
		GatewaySelection: config.GatewaySelectionConfig{
			SGW: config.GatewaySelectionSGWConfig{SGWAddress: "127.0.0.3:2123"},
			PGW: config.GatewaySelectionPGWConfig{
				PGWAddress:                    "127.0.0.4:2123",
				PreferS6AStatic:               preferS6A,
				HandoverRequiresSubscribedPGW: requireForHandover,
			},
		},
	}
}

var wifiPGW = net.ParseIP("10.90.250.92")

// TS 23.401 §4.3.8.1: for request type "handover" the HSS PDN GW is used and
// no further selection happens, independent of prefer_s6a_static.
func TestSelectPGWForHandoverUsesHSSPGWEvenWithoutPreferS6A(t *testing.T) {
	sel := NewSelector(staticOnlyConfig(false, false), zap.NewNop())
	apnCfg := &APNConfiguration{ServiceSelection: "ims", MIPHomeAgentAddresses: []net.IP{wifiPGW}}

	got, err := sel.SelectPGWFor(context.Background(), PGWRequest{APN: "ims", Interface: LogicalInterfaceS5, APNConfig: apnCfg, Handover: true})
	if err != nil {
		t.Fatalf("SelectPGWFor: %v", err)
	}
	if got.Source != SourceS6A || !got.Address.Equal(wifiPGW) {
		t.Fatalf("handover selection = source %s addr %s, want s6a %s", got.Source, got.UDPAddr(), wifiPGW)
	}

	// Initial request with prefer_s6a_static=false keeps today's behaviour.
	got, err = sel.SelectPGWFor(context.Background(), PGWRequest{APN: "ims", Interface: LogicalInterfaceS5, APNConfig: apnCfg})
	if err != nil {
		t.Fatalf("SelectPGWFor initial: %v", err)
	}
	if got.Source != SourceStaticYAML {
		t.Fatalf("initial selection source = %s, want %s", got.Source, SourceStaticYAML)
	}
}

func TestSelectPGWForHandoverUsesHSSPGWHost(t *testing.T) {
	sel := NewSelector(staticOnlyConfig(false, true), zap.NewNop())
	sel.lookupAddrFn = func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
		if host != "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org" {
			t.Fatalf("unexpected host lookup %q", host)
		}
		return []net.IP{wifiPGW}, time.Minute, nil
	}
	got, err := sel.SelectPGWFor(context.Background(), PGWRequest{
		APN: "ims", Interface: LogicalInterfaceS5, Handover: true,
		APNConfig: &APNConfiguration{ServiceSelection: "ims", MIPHomeAgentHost: "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org."},
	})
	if err != nil {
		t.Fatalf("SelectPGWFor: %v", err)
	}
	if got.Source != SourceS6A || got.Field != "MIP-Home-Agent-Host" || !got.Address.Equal(wifiPGW) {
		t.Fatalf("selection = source %s field %s addr %s", got.Source, got.Field, got.UDPAddr())
	}
}

func TestSelectPGWForHandoverWithoutHSSPGW(t *testing.T) {
	noPGW := &APNConfiguration{ServiceSelection: "ims"}
	failingHost := &APNConfiguration{ServiceSelection: "ims", MIPHomeAgentHost: "pgw.unresolvable.example"}
	for _, tc := range []struct {
		name    string
		require bool
		apnCfg  *APNConfiguration
		wantErr bool
	}{
		{"option off falls back", false, noPGW, false},
		{"option off, nil APN config, falls back", false, nil, false},
		{"option on rejects", true, noPGW, true},
		{"option on rejects unresolvable host", true, failingHost, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sel := NewSelector(staticOnlyConfig(true, tc.require), zap.NewNop())
			sel.lookupAddrFn = func(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
				return nil, 0, errors.New("NXDOMAIN")
			}
			got, err := sel.SelectPGWFor(context.Background(), PGWRequest{APN: "ims", Interface: LogicalInterfaceS5, APNConfig: tc.apnCfg, Handover: true})
			if tc.wantErr {
				if !errors.Is(err, ErrNoSubscribedPGWForHandover) {
					t.Fatalf("err = %v, want ErrNoSubscribedPGWForHandover", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("SelectPGWFor: %v", err)
			}
			if got.Source != SourceStaticYAML || got.UDPAddr() != "127.0.0.4:2123" {
				t.Fatalf("fallback = source %s addr %s", got.Source, got.UDPAddr())
			}
		})
	}
}

// The option only concerns handover: an initial request without an HSS PGW
// still selects normally.
func TestSelectPGWForInitialIgnoresHandoverOption(t *testing.T) {
	sel := NewSelector(staticOnlyConfig(true, true), zap.NewNop())
	got, err := sel.SelectPGWFor(context.Background(), PGWRequest{APN: "ims", Interface: LogicalInterfaceS5, APNConfig: &APNConfiguration{ServiceSelection: "ims"}})
	if err != nil {
		t.Fatalf("SelectPGWFor: %v", err)
	}
	if got.Source != SourceStaticYAML {
		t.Fatalf("selection source = %s, want %s", got.Source, SourceStaticYAML)
	}
}

func TestSubscribedPGWFallbackAllowed(t *testing.T) {
	dyn, static := PDNGWAllocationDynamic, PDNGWAllocationStatic
	hssSel := &Selection{Source: SourceS6A, Address: wifiPGW}
	for _, tc := range []struct {
		name string
		sel  *Selection
		req  PGWRequest
		want bool
	}{
		{"dynamic initial", hssSel, PGWRequest{APNConfig: &APNConfiguration{PDNGWAllocationType: &dyn}}, true},
		{"dynamic handover", hssSel, PGWRequest{Handover: true, APNConfig: &APNConfiguration{PDNGWAllocationType: &dyn}}, false},
		{"static", hssSel, PGWRequest{APNConfig: &APNConfiguration{PDNGWAllocationType: &static}}, false},
		{"absent = static", hssSel, PGWRequest{APNConfig: &APNConfiguration{}}, false},
		{"not the HSS PGW", &Selection{Source: SourceStaticYAML}, PGWRequest{APNConfig: &APNConfiguration{PDNGWAllocationType: &dyn}}, false},
		{"already a fallback", hssSel, PGWRequest{ExcludeSubscribedPGW: true, APNConfig: &APNConfiguration{PDNGWAllocationType: &dyn}}, false},
		{"no selection", nil, PGWRequest{APNConfig: &APNConfiguration{PDNGWAllocationType: &dyn}}, false},
	} {
		if got := SubscribedPGWFallbackAllowed(tc.sel, tc.req); got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestSelectPGWForExcludeSubscribedPGW(t *testing.T) {
	sel := NewSelector(staticOnlyConfig(true, false), zap.NewNop())
	got, err := sel.SelectPGWFor(context.Background(), PGWRequest{
		APN: "ims", Interface: LogicalInterfaceS5, ExcludeSubscribedPGW: true,
		APNConfig: &APNConfiguration{ServiceSelection: "ims", MIPHomeAgentAddresses: []net.IP{wifiPGW}},
	})
	if err != nil {
		t.Fatalf("SelectPGWFor: %v", err)
	}
	if got.Source != SourceStaticYAML || got.UDPAddr() != "127.0.0.4:2123" {
		t.Fatalf("selection = source %s addr %s, want the static PGW", got.Source, got.UDPAddr())
	}
}
