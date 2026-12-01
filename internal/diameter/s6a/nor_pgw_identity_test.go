package s6a

import (
	"context"
	"net"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/roaming"
	"github.com/vectorcore/mme/internal/uecontext"
)

func requireAVP(t *testing.T, avps []*diam.AVP, code, vendor uint32, wantM, wantV bool) *diam.AVP {
	t.Helper()
	for _, a := range avps {
		if a.Code == code && a.VendorID == vendor {
			if (a.Flags&avp.Mbit != 0) != wantM || (a.Flags&avp.Vbit != 0) != wantV {
				t.Fatalf("AVP %d flags %#x, want M=%t V=%t", code, a.Flags, wantM, wantV)
			}
			return a
		}
	}
	t.Fatalf("AVP %d (vendor %d) missing", code, vendor)
	return nil
}

func hasAVP(avps []*diam.AVP, code uint32) bool {
	for _, a := range avps {
		if a.Code == code {
			return true
		}
	}
	return false
}

// TS 29.272 Table 5.2.5.1.1/1 PGW update: MIP6-Agent-Info (IETF, vendor 0,
// M, no V), Service-Selection (vendor 0), Context-Identifier (3GPP),
// Visited-Network-Identifier (3GPP) when the identity has no FQDN.
func TestAddPGWIdentityAVPsAddressOnly(t *testing.T) {
	h := &Handlers{diameterCfg: config.DiameterConfig{OriginHost: "mme.test", OriginRealm: "test"}}
	m := h.buildNOR("mme.test;1", "311435300070599", "hss.test", "test")
	addPGWIdentityAVPs(m, PGWIdentity{
		APN:                      "ims",
		ContextIdentifier:        2,
		Address:                  net.ParseIP("10.90.250.92"),
		VisitedNetworkIdentifier: "mnc435.mcc311.3gppnetwork.org",
	})
	if _, err := m.Serialize(); err != nil {
		t.Fatalf("serialize NOR: %v", err)
	}
	mip := requireAVP(t, m.AVP, avp.MIP6AgentInfo, 0, true, false)
	group := mip.Data.(*diam.GroupedAVP).AVP
	addr := requireAVP(t, group, avp.MIPHomeAgentAddress, 0, true, false)
	if got := net.IP(addr.Data.(datatype.Address)); !got.Equal(net.ParseIP("10.90.250.92")) {
		t.Fatalf("MIP-Home-Agent-Address = %v", got)
	}
	if hasAVP(group, avp.MIPHomeAgentHost) {
		t.Fatal("MIP-Home-Agent-Host present without a host")
	}
	if got := string(requireAVP(t, m.AVP, avp.ServiceSelection, 0, true, false).Data.(datatype.UTF8String)); got != "ims" {
		t.Fatalf("Service-Selection = %q", got)
	}
	if got := uint32(requireAVP(t, m.AVP, avp.ContextIdentifier, vendor3GPP, true, true).Data.(datatype.Unsigned32)); got != 2 {
		t.Fatalf("Context-Identifier = %d", got)
	}
	if got := string(requireAVP(t, m.AVP, avp.VisitedNetworkIdentifier, vendor3GPP, true, true).Data.(datatype.OctetString)); got != "mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("Visited-Network-Identifier = %q", got)
	}
	if hasAVP(m.AVP, avpAlertReason) {
		t.Fatal("PGW update NOR carries Alert-Reason")
	}
	requireAVP(t, m.AVP, avp.OriginHost, 0, true, false)
}

func TestAddPGWIdentityAVPsHostAndNoContextIdentifier(t *testing.T) {
	h := &Handlers{diameterCfg: config.DiameterConfig{OriginHost: "mme.test", OriginRealm: "test"}}
	m := h.buildNOR("mme.test;2", "311435300070599", "hss.test", "test")
	addPGWIdentityAVPs(m, PGWIdentity{
		APN:     "internet",
		Address: net.ParseIP("10.90.250.92"),
		Host:    "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org",
		Realm:   "epc.mnc435.mcc311.3gppnetwork.org",
	})
	if _, err := m.Serialize(); err != nil {
		t.Fatalf("serialize NOR: %v", err)
	}
	group := requireAVP(t, m.AVP, avp.MIP6AgentInfo, 0, true, false).Data.(*diam.GroupedAVP).AVP
	hostGroup := requireAVP(t, group, avp.MIPHomeAgentHost, 0, true, false).Data.(*diam.GroupedAVP).AVP
	if got := string(requireAVP(t, hostGroup, avp.DestinationHost, 0, true, false).Data.(datatype.DiameterIdentity)); got != "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("Destination-Host = %q", got)
	}
	if got := string(requireAVP(t, hostGroup, avp.DestinationRealm, 0, true, false).Data.(datatype.DiameterIdentity)); got != "epc.mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("Destination-Realm = %q", got)
	}
	if hasAVP(m.AVP, avp.ContextIdentifier) {
		t.Fatal("Context-Identifier 0 must be omitted")
	}
	if hasAVP(m.AVP, avp.VisitedNetworkIdentifier) {
		t.Fatal("Visited-Network-Identifier not set but present")
	}
}

func TestSendNotifyPGWIdentityRejectsIncompleteIdentity(t *testing.T) {
	h := NewHandlers(config.S6aConfig{}, testDiameterConfig(), uecontext.NewManager(), nil, zap.NewNop())
	dest := roaming.S6aRequest{SubscriberIMSI: "311435300070599"}
	if _, err := h.SendNotifyPGWIdentity(context.Background(), dest, PGWIdentity{Address: net.ParseIP("10.90.250.92")}); err == nil {
		t.Fatal("NOR without APN accepted")
	}
	if _, err := h.SendNotifyPGWIdentity(context.Background(), dest, PGWIdentity{APN: "ims"}); err == nil {
		t.Fatal("NOR without address or host accepted")
	}
}
