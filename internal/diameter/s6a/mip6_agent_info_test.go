package s6a

import (
	"net"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/uecontext"
)

// TS 29.272 §7.3.45 / RFC 5447 §4.2: the ULA keeps both MIP-Home-Agent-
// Addresses (IPv6 sent first here) and the MIP-Home-Agent-Host realm.
func TestHandleULAKeepsAllMIPHomeAgentAddressesAndRealm(t *testing.T) {
	v4 := net.ParseIP("10.90.250.92").To4()
	v6 := net.ParseIP("2001:db8::92")
	apn := []*diam.AVP{
		diam.NewAVP(avp.ContextIdentifier, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Unsigned32(1)),
		diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("ims")),
		diam.NewAVP(avp.PDNType, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Enumerated(2)),
		diam.NewAVP(avp.MIP6AgentInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.MIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(v6)),
			diam.NewAVP(avp.MIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(v4)),
			diam.NewAVP(avp.MIPHomeAgentHost, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc.mnc435.mcc311.3gppnetwork.org")),
				diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("pgw1")),
			}}),
		}}),
	}
	m := diam.NewRequest(diam.UpdateLocation, appIDS6a, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("sid-mip6"))
	m.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
	m.NewAVP(avp.SubscriptionData, avp.Vbit|avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.APNConfigurationProfile, avp.Vbit|avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.ContextIdentifier, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Unsigned32(1)),
			diam.NewAVP(avp.AllAPNConfigurationsIncludedIndicator, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Enumerated(0)),
			diam.NewAVP(avp.APNConfiguration, avp.Vbit|avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: apn}),
		}}),
	}})

	result := &capturingResultHandler{}
	h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), uecontext.NewManager(), result, zap.NewNop())
	h.pendingULR.Store("sid-mip6", uint32(8))
	h.handleULA(nil, m)

	if !result.called || result.err != nil || result.profile == nil {
		t.Fatalf("ULA result: called=%t err=%v profile=%v", result.called, result.err, result.profile)
	}
	cfg, ok := result.profile.APNs["ims"]
	if !ok {
		t.Fatalf("ims APN missing: %+v", result.profile.APNs)
	}
	if len(cfg.MIPHomeAgentAddresses) != 2 || !cfg.MIPHomeAgentAddresses[0].Equal(v6) || !cfg.MIPHomeAgentAddresses[1].Equal(v4) {
		t.Fatalf("MIP-Home-Agent-Address got %v, want [%s %s]", cfg.MIPHomeAgentAddresses, v6, v4)
	}
	if cfg.MIPHomeAgentHost != "pgw1" || cfg.MIPHomeAgentRealm != "epc.mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("MIP-Home-Agent-Host got host %q realm %q", cfg.MIPHomeAgentHost, cfg.MIPHomeAgentRealm)
	}

	stored := uecontext.SubscriberAPNConfigsFromProfile(result.profile)["ims"]
	if len(stored.MIPHomeAgentAddresses) != 2 || stored.MIPHomeAgentRealm != cfg.MIPHomeAgentRealm {
		t.Fatalf("stored config lost MIP6-Agent-Info: %+v", stored)
	}
	stored.MIPHomeAgentAddresses[0][0] ^= 0xff
	if !cfg.MIPHomeAgentAddresses[0].Equal(v6) {
		t.Fatal("stored addresses share memory with the profile")
	}
}

func TestMIPHomeAgentAddressesDropsNonIPValues(t *testing.T) {
	got := mipHomeAgentAddresses([]datatype.Address{
		datatype.Address(net.ParseIP("10.90.250.92").To4()),
		datatype.Address([]byte{1, 2, 3}),
		datatype.Address(net.ParseIP("2001:db8::92")),
	})
	if len(got) != 2 || got[0].To4() == nil || got[1].To4() != nil {
		t.Fatalf("got %v, want one IPv4 and one IPv6 address", got)
	}
}
