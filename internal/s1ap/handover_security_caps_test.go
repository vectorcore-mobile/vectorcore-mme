package s1ap

import (
	"bytes"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
)

// handoverRequestSecurityCaps triggers Handover Required for ue and returns
// the UE Security Capabilities IE of the Handover Request sent to the target.
func handoverRequestSecurityCaps(t *testing.T, srv *Server, tgtCh chan []byte, mmeUEID uint32) []byte {
	t.Helper()
	srv.handleHandoverRequired(srcAddr, &pdu.PDU{}, buildHORequiredIEs(mmeUEID, srcENBID, buildTargetIDBytes(tgtGlobalID)))
	raw, ok := waitMsg(tgtCh, 200*time.Millisecond)
	if !ok {
		t.Fatal("no Handover Request sent to target")
	}
	if decodeProcCode(raw) != pdu.ProcHandoverResourceAllocation {
		t.Fatalf("unexpected procedure %d sent to target", decodeProcCode(raw))
	}
	val, ok := ieValueByID(t, raw, pdu.IEUESecurityCapabilities)
	if !ok {
		t.Fatal("Handover Request missing UE Security Capabilities")
	}
	return val
}

func TestHandoverRequest_UESecurityCapabilitiesEchoUENetworkCapability(t *testing.T) {
	srv, _, tgtCh := setupTwoENBServer(newMBRMock(nil))
	ue := makeHOUE(srv)
	ue.Lock()
	// EEA0/1/2/3 and EIA1/2/3 supported; EEA2/EIA2 currently selected.
	ue.UENetworkCapability = []byte{0xF0, 0x70, 0x00, 0x00}
	ue.EncAlg = 2
	ue.IntAlg = 2
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()

	got := handoverRequestSecurityCaps(t, srv, tgtCh, mmeUEID)

	// Same encoding Initial Context Setup uses for this UE.
	want := ies.EncodeUESecurityCapabilities(0xF0, 0x70)
	if !bytes.Equal(got, want) {
		t.Fatalf("UE Security Capabilities = % X, want % X (UE network capability)", got, want)
	}
	selectedOnly := ies.EncodeUESecurityCapabilities(1<<5, 1<<5)
	if bytes.Equal(got, selectedOnly) {
		t.Fatal("Handover Request still advertises only the selected algorithms")
	}
}

func TestHandoverRequest_UESecurityCapabilitiesFallBackToSelectedAlgorithms(t *testing.T) {
	srv, _, tgtCh := setupTwoENBServer(newMBRMock(nil))
	ue := makeHOUE(srv)
	ue.Lock()
	ue.UENetworkCapability = nil
	ue.EncAlg = 1
	ue.IntAlg = 2
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()

	got := handoverRequestSecurityCaps(t, srv, tgtCh, mmeUEID)
	want := ies.EncodeUESecurityCapabilities(1<<6, 1<<5)
	if !bytes.Equal(got, want) {
		t.Fatalf("UE Security Capabilities = % X, want % X (selected algorithms)", got, want)
	}
}

func TestHandoverUESecurityCapabilities(t *testing.T) {
	cases := []struct {
		name             string
		cap              []byte
		encAlg, intAlg   uint8
		wantEEA, wantEIA uint8
	}{
		{"uses UE capability octets", []byte{0xE0, 0x60, 0x80}, 2, 2, 0xE0, 0x60},
		{"exactly two octets", []byte{0xC0, 0x40}, 1, 1, 0xC0, 0x40},
		{"fallback EEA2/EIA2", nil, 2, 2, 0x20, 0x20},
		{"fallback EEA0 keeps EEA0 bit", []byte{0x80}, 0, 1, 0x80, 0x40},
		{"fallback out-of-range algorithm", nil, 9, 1, 0x00, 0x40},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eea, eia := handoverUESecurityCapabilities(tc.cap, tc.encAlg, tc.intAlg)
			if eea != tc.wantEEA || eia != tc.wantEIA {
				t.Fatalf("got EEA=%#02x EIA=%#02x, want EEA=%#02x EIA=%#02x", eea, eia, tc.wantEEA, tc.wantEIA)
			}
		})
	}
}
