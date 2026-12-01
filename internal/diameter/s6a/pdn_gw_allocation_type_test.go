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

// buildTestULAWithAPN builds a ULA whose single APN-Configuration carries
// MIP6-Agent-Info and, when allocationType is non-nil, PDN-GW-Allocation-Type.
func buildTestULAWithAPN(sessionID string, allocationType *int32) *diam.Message {
	apn := []*diam.AVP{
		diam.NewAVP(avp.ContextIdentifier, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Unsigned32(1)),
		diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("ims")),
		diam.NewAVP(avp.PDNType, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Enumerated(0)),
		diam.NewAVP(avp.MIP6AgentInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.MIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(net.ParseIP("10.90.250.92").To4())),
		}}),
	}
	if allocationType != nil {
		apn = append(apn, diam.NewAVP(avp.PDNGWAllocationType, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Enumerated(*allocationType)))
	}
	m := diam.NewRequest(diam.UpdateLocation, appIDS6a, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sessionID))
	m.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
	m.NewAVP(avp.SubscriptionData, avp.Vbit|avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.APNConfigurationProfile, avp.Vbit|avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.ContextIdentifier, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Unsigned32(1)),
			diam.NewAVP(avp.AllAPNConfigurationsIncludedIndicator, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Enumerated(0)),
			diam.NewAVP(avp.APNConfiguration, avp.Vbit|avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: apn}),
		}}),
	}})
	return m
}

// TS 29.272 §5.2.1.1.2: MIP6-Agent-Info without PDN-GW-Allocation-Type
// means STATIC, but that is a different statement from "HSS sent STATIC";
// the decoded profile must keep absent (nil) apart from 0.
func TestHandleULADecodesPDNGWAllocationTypePresence(t *testing.T) {
	static, dynamic := int32(0), int32(1)
	for _, tc := range []struct {
		name string
		sent *int32
	}{
		{"absent", nil},
		{"STATIC", &static},
		{"DYNAMIC", &dynamic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := &capturingResultHandler{}
			h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), uecontext.NewManager(), result, zap.NewNop())
			h.pendingULR.Store("sid-alloc", uint32(7))

			h.handleULA(nil, buildTestULAWithAPN("sid-alloc", tc.sent))

			if !result.called || result.err != nil || result.profile == nil {
				t.Fatalf("ULA result: called=%t err=%v profile=%v", result.called, result.err, result.profile)
			}
			cfg, ok := result.profile.APNs["ims"]
			if !ok {
				t.Fatalf("ims APN missing: %+v", result.profile.APNs)
			}
			if len(cfg.MIPHomeAgentAddresses) != 1 || !cfg.MIPHomeAgentAddresses[0].Equal(net.ParseIP("10.90.250.92")) {
				t.Fatalf("MIP-Home-Agent-Address got %v", cfg.MIPHomeAgentAddresses)
			}
			got := cfg.PDNGWAllocationType
			switch {
			case tc.sent == nil && got != nil:
				t.Fatalf("PDN-GW-Allocation-Type got %d, want nil (absent)", *got)
			case tc.sent != nil && got == nil:
				t.Fatalf("PDN-GW-Allocation-Type got nil, want %d", *tc.sent)
			case tc.sent != nil && *got != *tc.sent:
				t.Fatalf("PDN-GW-Allocation-Type got %d, want %d", *got, *tc.sent)
			}
		})
	}
}

// The IDR shares the decoder: absent stays nil in the stored UE config.
func TestHandleIDRKeepsPDNGWAllocationTypeAbsent(t *testing.T) {
	const imsi = "311435300070599"
	h, ue := idrTestUE(t, imsi)
	msg := buildTestIDRWithAPNs(imsi, 0, testAPNConfig{contextID: 2, apn: "ims"})
	h.handleIDR(discardConn{}, msg)

	ue.Lock()
	defer ue.Unlock()
	if got := ue.SubscriberAPNConfigs["ims"].PDNGWAllocationType; got != nil {
		t.Fatalf("stored PDN-GW-Allocation-Type got %d, want nil (absent)", *got)
	}
}
