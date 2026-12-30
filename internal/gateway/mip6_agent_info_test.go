package gateway

import (
	"context"
	"net"
	"testing"
	"time"

	"go.uber.org/zap"
)

// TS 29.272 §7.3.45: MIP6-Agent-Info carries up to one IPv4 and one IPv6
// MIP-Home-Agent-Address. The family follows prefer_ipv6, as for DNS
// results, whatever order the HSS sent them in.
func TestSelectS6APGWPicksAddressFamily(t *testing.T) {
	v4 := net.ParseIP("10.90.250.92").To4()
	v6 := net.ParseIP("2001:db8::92")
	for _, tc := range []struct {
		name       string
		addrs      []net.IP
		preferIPv6 bool
		want       net.IP
	}{
		{"v6 first, prefer IPv4", []net.IP{v6, v4}, false, v4},
		{"v4 first, prefer IPv6", []net.IP{v4, v6}, true, v6},
		{"v4 first, prefer IPv4", []net.IP{v4, v6}, false, v4},
		{"only v6, prefer IPv4", []net.IP{v6}, false, v6},
		{"only v4, prefer IPv6", []net.IP{v4}, true, v4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := staticOnlyConfig(true, false)
			cfg.GatewaySelection.DNS.Resolver.PreferIPv6 = tc.preferIPv6
			sel := NewSelector(cfg, zap.NewNop())
			got, err := sel.SelectPGWFor(context.Background(), PGWRequest{
				APN: "ims", Interface: LogicalInterfaceS5,
				APNConfig: &APNConfiguration{ServiceSelection: "ims", MIPHomeAgentAddresses: tc.addrs},
			})
			if err != nil {
				t.Fatalf("SelectPGWFor: %v", err)
			}
			if got.Source != SourceS6A || got.Field != "MIP-Home-Agent-Address" || !got.Address.Equal(tc.want) {
				t.Fatalf("selection = source %s field %s addr %s, want %s", got.Source, got.Field, got.Address, tc.want)
			}
		})
	}
}

func TestMIPHomeAgentHostFQDN(t *testing.T) {
	for _, tc := range []struct{ host, realm, want string }{
		{"topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org", "epc.mnc435.mcc311.3gppnetwork.org", "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org"},
		{"pgw1.example.net.", "", "pgw1.example.net"},
		{"pgw1", "epc.mnc435.mcc311.3gppnetwork.org.", "pgw1.epc.mnc435.mcc311.3gppnetwork.org"},
		{"pgw1", "", "pgw1"},
		{"", "epc.mnc435.mcc311.3gppnetwork.org", ""},
	} {
		if got := MIPHomeAgentHostFQDN(tc.host, tc.realm); got != tc.want {
			t.Errorf("MIPHomeAgentHostFQDN(%q, %q) = %q, want %q", tc.host, tc.realm, got, tc.want)
		}
	}
}

// A bare MIP-Home-Agent-Host Destination-Host is resolved in its
// Destination-Realm, and the Selection carries the qualified name.
func TestSelectS6APGWQualifiesBareHostWithRealm(t *testing.T) {
	sel := NewSelector(staticOnlyConfig(false, true), zap.NewNop())
	const fqdn = "pgw1.epc.mnc435.mcc311.3gppnetwork.org"
	sel.lookupAddrFn = func(_ context.Context, host string) ([]net.IP, time.Duration, error) {
		if host != fqdn {
			t.Fatalf("host lookup %q, want %q", host, fqdn)
		}
		return []net.IP{wifiPGW}, time.Minute, nil
	}
	got, err := sel.SelectPGWFor(context.Background(), PGWRequest{
		APN: "ims", Interface: LogicalInterfaceS5, Handover: true,
		APNConfig: &APNConfiguration{ServiceSelection: "ims", MIPHomeAgentHost: "pgw1", MIPHomeAgentRealm: "epc.mnc435.mcc311.3gppnetwork.org"},
	})
	if err != nil {
		t.Fatalf("SelectPGWFor: %v", err)
	}
	if got.Field != "MIP-Home-Agent-Host" || got.Hostname != fqdn || !got.Address.Equal(wifiPGW) {
		t.Fatalf("selection = field %s host %s addr %s", got.Field, got.Hostname, got.Address)
	}
}
