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
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

type testAPNConfig struct {
	contextID  uint32
	apn        string
	pgwAddress net.IP // MIP-Home-Agent-Address, optional
	pgwHost    string // MIP-Home-Agent-Host Destination-Host, optional
}

// apnConfigurationAVP builds an APN-Configuration as vectorcore-hss sends
// it in ULA/IDR (TS 29.272 §7.3.35): MIP6-Agent-Info with IETF AVPs
// (vendor 0) and PDN-GW-Allocation-Type DYNAMIC.
func apnConfigurationAVP(c testAPNConfig) *diam.AVP {
	children := []*diam.AVP{
		diam.NewAVP(avp.ContextIdentifier, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Unsigned32(c.contextID)),
		diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String(c.apn)),
		diam.NewAVP(avp.PDNType, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Enumerated(0)),
	}
	if c.pgwAddress != nil || c.pgwHost != "" {
		var mip []*diam.AVP
		if c.pgwAddress != nil {
			mip = append(mip, diam.NewAVP(avp.MIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(c.pgwAddress.To4())))
		}
		if c.pgwHost != "" {
			mip = append(mip, diam.NewAVP(avp.MIPHomeAgentHost, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc.mnc435.mcc311.3gppnetwork.org")),
				diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(c.pgwHost)),
			}}))
		}
		children = append(children,
			diam.NewAVP(avp.MIP6AgentInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: mip}),
			diam.NewAVP(avp.PDNGWAllocationType, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Enumerated(1)),
		)
	}
	return diam.NewAVP(avp.APNConfiguration, avp.Vbit|avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: children})
}

func buildTestIDRWithAPNs(imsi string, allIncludedIndicator int32, apns ...testAPNConfig) *diam.Message {
	m := diam.NewRequest(diam.InsertSubscriberData, appIDS6a, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("idr-apn-sid"))
	m.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	m.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	var subData []*diam.AVP
	if len(apns) > 0 {
		profile := []*diam.AVP{
			diam.NewAVP(avp.ContextIdentifier, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Unsigned32(1)),
			diam.NewAVP(avp.AllAPNConfigurationsIncludedIndicator, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Enumerated(allIncludedIndicator)),
		}
		for _, c := range apns {
			profile = append(profile, apnConfigurationAVP(c))
		}
		subData = append(subData, diam.NewAVP(avp.APNConfigurationProfile, avp.Vbit|avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: profile}))
	}
	m.NewAVP(avp.SubscriptionData, avp.Vbit|avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: subData})
	return m
}

func idrTestUE(t *testing.T, imsi string) (*Handlers, *uecontext.Context) {
	t.Helper()
	ueManager := uecontext.NewManager()
	ue := ueManager.Allocate()
	ue.Lock()
	ue.IMSI = imsi
	ue.EMMState = emm.StateRegistered
	ue.SubscriberAPNs = []string{"ims", "internet"}
	ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"internet": {ContextIdentifier: 1, ServiceSelection: "internet", QCI: 9},
		"ims":      {ContextIdentifier: 2, ServiceSelection: "ims", QCI: 5},
	}
	ue.Unlock()
	ueManager.Register(ue)
	h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), ueManager, nil, zap.NewNop())
	return h, ue
}

// M7: the HSS pushes the Wi-Fi PDN GW for `ims` with an IDR carrying the
// full APN-Configuration-Profile (All_APN_CONFIGURATIONS_INCLUDED). The MME
// replaces its stored APN configurations so a later handover PDN request
// for `ims` sees MIP6-Agent-Info.
func TestHandleIDRReplacesAPNConfigurationsWhenAllIncluded(t *testing.T) {
	const imsi = "311435300070599"
	h, ue := idrTestUE(t, imsi)

	h.handleIDR(discardConn{}, buildTestIDRWithAPNs(imsi, 0,
		testAPNConfig{contextID: 1, apn: "internet"},
		testAPNConfig{contextID: 2, apn: "ims", pgwAddress: net.ParseIP("10.90.250.92"), pgwHost: "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org"},
	))

	ue.Lock()
	defer ue.Unlock()
	if len(ue.SubscriberAPNConfigs) != 2 {
		t.Fatalf("stored APN configs got %d, want 2: %+v", len(ue.SubscriberAPNConfigs), ue.SubscriberAPNConfigs)
	}
	ims := ue.SubscriberAPNConfigs["ims"]
	if len(ims.MIPHomeAgentAddresses) != 1 || !ims.MIPHomeAgentAddresses[0].Equal(net.ParseIP("10.90.250.92")) {
		t.Fatalf("ims MIP-Home-Agent-Address got %v, want 10.90.250.92", ims.MIPHomeAgentAddresses)
	}
	if ims.MIPHomeAgentHost != "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("ims MIP-Home-Agent-Host got %q", ims.MIPHomeAgentHost)
	}
	if ims.MIPHomeAgentRealm != "epc.mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("ims MIP-Home-Agent-Host Destination-Realm got %q", ims.MIPHomeAgentRealm)
	}
	if ims.PDNGWAllocationType == nil || *ims.PDNGWAllocationType != 1 {
		t.Fatalf("ims PDN-GW-Allocation-Type got %v, want DYNAMIC (1)", ims.PDNGWAllocationType)
	}
	if ims.QCI != 0 {
		// Replaced wholesale: the stored QCI 5 is gone because this IDR's
		// APN-Configuration carried no QoS profile.
		t.Fatalf("ims QCI got %d, want the IDR's value 0 (replace, not merge)", ims.QCI)
	}
	if got := ue.SubscriberAPNs; len(got) != 2 || got[0] != "ims" || got[1] != "internet" {
		t.Fatalf("SubscriberAPNs got %v, want [ims internet]", got)
	}
}

func TestHandleIDRAllIncludedDropsAPNsNotSent(t *testing.T) {
	const imsi = "311435300070599"
	h, ue := idrTestUE(t, imsi)

	h.handleIDR(discardConn{}, buildTestIDRWithAPNs(imsi, 0, testAPNConfig{contextID: 1, apn: "internet"}))

	ue.Lock()
	defer ue.Unlock()
	if _, ok := ue.SubscriberAPNConfigs["ims"]; ok {
		t.Fatal("ims still stored after an all-included IDR without it")
	}
	if got := ue.SubscriberAPNs; len(got) != 1 || got[0] != "internet" {
		t.Fatalf("SubscriberAPNs got %v, want [internet]", got)
	}
}

// MODIFIED_ADDED_APN_CONFIGURATIONS_INCLUDED: only the sent APN changes; an
// entry with the same Context-Identifier is replaced, others are kept.
func TestHandleIDRMergesModifiedAPNConfiguration(t *testing.T) {
	const imsi = "311435300070599"
	h, ue := idrTestUE(t, imsi)

	h.handleIDR(discardConn{}, buildTestIDRWithAPNs(imsi, 1,
		testAPNConfig{contextID: 2, apn: "IMS", pgwAddress: net.ParseIP("10.90.250.92")},
	))

	ue.Lock()
	defer ue.Unlock()
	if _, ok := ue.SubscriberAPNConfigs["ims"]; ok {
		t.Fatal("old ims entry with the same Context-Identifier not replaced")
	}
	if got := ue.SubscriberAPNConfigs["IMS"].MIPHomeAgentAddresses; len(got) != 1 || !got[0].Equal(net.ParseIP("10.90.250.92")) {
		t.Fatalf("IMS MIP-Home-Agent-Address got %v, want 10.90.250.92", got)
	}
	if got := ue.SubscriberAPNConfigs["internet"].QCI; got != 9 {
		t.Fatalf("internet entry changed: QCI got %d, want 9", got)
	}
}

// An IDR without APN-Configuration-Profile (e.g. Access-Restriction-Data
// only) leaves the stored APN configurations alone.
func TestHandleIDRWithoutAPNConfigurationProfileKeepsAPNs(t *testing.T) {
	const imsi = "311435300070599"
	h, ue := idrTestUE(t, imsi)

	h.handleIDR(discardConn{}, buildTestIDRWithAPNs(imsi, 0))

	ue.Lock()
	defer ue.Unlock()
	if len(ue.SubscriberAPNConfigs) != 2 || ue.SubscriberAPNConfigs["ims"].QCI != 5 {
		t.Fatalf("stored APN configs changed: %+v", ue.SubscriberAPNConfigs)
	}
}

// Existing PDN connections are not touched by an IDR APN update.
func TestHandleIDRDoesNotTouchActivePDN(t *testing.T) {
	const imsi = "311435300070599"
	h, ue := idrTestUE(t, imsi)
	ue.Lock()
	ue.PDNs = map[string]*uecontext.PDNContext{
		"ims": {APN: "ims", DefaultEBI: 6, SelectedPGW: net.ParseIP("10.90.250.93"), State: "active"},
	}
	ue.Unlock()

	h.handleIDR(discardConn{}, buildTestIDRWithAPNs(imsi, 0,
		testAPNConfig{contextID: 2, apn: "ims", pgwAddress: net.ParseIP("10.90.250.92")},
	))

	ue.Lock()
	defer ue.Unlock()
	if got := ue.PDNs["ims"].SelectedPGW; !got.Equal(net.ParseIP("10.90.250.93")) || ue.PDNs["ims"].State != "active" {
		t.Fatalf("active ims PDN changed: %+v", ue.PDNs["ims"])
	}
}
