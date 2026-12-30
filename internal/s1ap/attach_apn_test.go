package s1ap

import (
	"bytes"
	"net"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

const attachIMSPGW = "10.90.250.92"

// attachAPNProfile subscribes "internet" (default) and "ims"; ims carries
// an HSS PGW.
func attachAPNProfile() *gateway.SubscriberProfile {
	return &gateway.SubscriberProfile{
		DefaultContextID: 1,
		APNs: map[string]gateway.APNConfiguration{
			"internet": {ContextIdentifier: 1, ServiceSelection: "internet", PDNType: gtpv2.PDNTypeIPv4,
				QCI: 9, ARPPriority: 8, APNAMBRDown: 512, APNAMBRUp: 384},
			"ims": {ContextIdentifier: 2, ServiceSelection: "ims", PDNType: gtpv2.PDNTypeIPv4,
				QCI: 5, ARPPriority: 1, APNAMBRDown: 256, APNAMBRUp: 256,
				MIPHomeAgentAddresses: []net.IP{net.ParseIP(attachIMSPGW)}},
		},
		UEAMBRDown: 1024,
		UEAMBRUp:   1024,
	}
}

func attachAPNTestUE(srv *Server, remoteAddr string, requestType uint8, requestedAPN string, esmInfoTransfer bool) *uecontext.Context {
	ue := allocateTestUE(srv, remoteAddr, 0, false)
	ue.Lock()
	ue.ENBS1APID = 77
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.ECMState = emm.ECMConnected
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.PDNRequestPTI = 3
	ue.PDNRequestType = requestType
	ue.PDNRequestAPN = requestedAPN
	ue.PDNRequestESMInfoTransfer = esmInfoTransfer
	ue.PCO = []byte{0x80, 0x00, 0x0d, 0x00}
	ue.Unlock()
	return ue
}

// TS 23.401 §5.3.2.1: the attach PDN is on the APN the UE provided when it
// is subscribed, else on the default APN; HI only when the UE's APN is used.
func TestAttachUsesUERequestedAPN(t *testing.T) {
	for _, tc := range []struct {
		name         string
		requestType  uint8
		requestedAPN string
		wantAPN      string
		wantHI       bool
		wantPGW      string // "" = not checked
	}{
		{"no APN: default", esm.RequestTypeInitial, "", "internet", false, ""},
		{"subscribed APN used", esm.RequestTypeInitial, "IMS", "ims", false, ""},
		{"handover to the requested APN: its HSS PGW with HI", esm.RequestTypeHandover, "ims", "ims", true, attachIMSPGW},
		{"unsubscribed APN: default, no HI", esm.RequestTypeHandover, "mms", "internet", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &capturingCSRS11{}
			srv := newTestServer(mock)
			srv.gatewaySel = handoverSelector(false)
			const remoteAddr = "10.0.0.61:36412"
			_ = registerTestENBWithChan(srv, remoteAddr)
			ue := attachAPNTestUE(srv, remoteAddr, tc.requestType, tc.requestedAPN, false)

			srv.HandleULAResultWithSubscriberProfile(ue.MMEUES1APID, "15551234567", attachAPNProfile(), nil)

			if len(mock.csrCalls) != 1 {
				t.Fatalf("CSR calls got %d, want 1", len(mock.csrCalls))
			}
			csr := mock.csrCalls[0]
			if csr.APN != tc.wantAPN || csr.HandoverIndication != tc.wantHI {
				t.Fatalf("CSR APN %q HI %t, want %q HI %t", csr.APN, csr.HandoverIndication, tc.wantAPN, tc.wantHI)
			}
			if tc.wantPGW != "" && csr.PGWIP.String() != tc.wantPGW {
				t.Fatalf("CSR PGW %s, want %s", csr.PGWIP, tc.wantPGW)
			}
			ue.Lock()
			apn, defaultAPN := ue.APN, ue.DefaultAPN
			ue.Unlock()
			if apn != tc.wantAPN || defaultAPN != "internet" {
				t.Fatalf("ue APN %q default %q, want %q / internet", apn, defaultAPN, tc.wantAPN)
			}
		})
	}
}

// TS 24.301 §6.6.1: with the ESM information transfer flag the MME asks for
// the APN/PCO after security and before the Create Session Request.
func TestAttachESMInformationTransfer(t *testing.T) {
	mock := &capturingCSRS11{}
	srv := newTestServer(mock)
	srv.gatewaySel = handoverSelector(false)
	const remoteAddr = "10.0.0.62:36412"
	ch := registerTestENBWithChan(srv, remoteAddr)
	ue := attachAPNTestUE(srv, remoteAddr, esm.RequestTypeHandover, "", true)

	srv.HandleULAResultWithSubscriberProfile(ue.MMEUES1APID, "15551234567", attachAPNProfile(), nil)

	if len(mock.csrCalls) != 0 {
		t.Fatalf("CSR sent before the ESM information transfer: %d", len(mock.csrCalls))
	}
	select {
	case raw := <-ch:
		plain := decodeDownlinkNASFromRawPDU(t, raw)[6:]
		if plain[1] != 3 || plain[2] != esm.MsgESMInformationRequest {
			t.Fatalf("downlink NAS % x, want ESM Information Request with PTI 3", plain)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no ESM Information Request sent")
	}
	ue.Lock()
	step := ue.AttachStep
	ue.Unlock()
	if step != uecontext.AttachStepWaitingESMInfo {
		t.Fatalf("attach step %d, want waiting for ESM information", step)
	}

	// A response with another PTI is ignored.
	if err := srv.handleESMInformationResponse(ue, &esm.ESMInformationResponse{ProcedureTransactionID: 9, APN: "ims"}, zap.NewNop()); err != nil {
		t.Fatalf("handleESMInformationResponse: %v", err)
	}
	if len(mock.csrCalls) != 0 {
		t.Fatal("CSR sent for a PTI mismatch")
	}

	pco := []byte{0x80, 0x00, 0x0a, 0x00}
	result := &nas.DecodeResult{Plain: append([]byte{0x02, 0x03, esm.MsgESMInformationResponse,
		0x28, 0x04, 0x03, 'i', 'm', 's', 0x27, byte(len(pco))}, pco...)}
	if err := srv.processESM(ue, result, zap.NewNop()); err != nil {
		t.Fatalf("processESM: %v", err)
	}
	if len(mock.csrCalls) != 1 {
		t.Fatalf("CSR calls got %d after the ESM Information Response, want 1", len(mock.csrCalls))
	}
	csr := mock.csrCalls[0]
	if csr.APN != "ims" || !csr.HandoverIndication || csr.PGWIP.String() != attachIMSPGW || !bytes.Equal(csr.PCO, pco) {
		t.Fatalf("CSR APN %q HI %t PGW %s PCO % x", csr.APN, csr.HandoverIndication, csr.PGWIP, csr.PCO)
	}
	ue.Lock()
	step = ue.AttachStep
	ue.Unlock()
	if step != uecontext.AttachStepWaitingCSRsp {
		t.Fatalf("attach step %d, want waiting for the CSR response", step)
	}
}

// After an attach on a non-default APN, a PDN Connectivity Request without
// an APN goes to the default APN (TS 23.401 §5.10.2).
func TestStandalonePDNWithoutAPNUsesDefaultAPN(t *testing.T) {
	mock := &capturingCSRS11{}
	srv := newTAUTestServer()
	srv.s11 = mock
	srv.gatewaySel = handoverSelector(false)
	const remoteAddr = "10.0.0.63:36412"
	_ = setupSendCapture(srv, remoteAddr)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435300070599"
	ue.ENBGlobalID = remoteAddr
	ue.ENBS1APID = 263
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.ECMState = emm.ECMConnected
	ue.APN, ue.DefaultAPN = "ims", "internet"
	ue.SubscriberAPNs = []string{"internet", "ims"}
	ue.SubscriberAPNConfigs = uecontext.SubscriberAPNConfigsFromProfile(attachAPNProfile())
	ue.PDNs = map[string]*uecontext.PDNContext{"ims": {APN: "ims", DefaultEBI: 5, State: "active"}}
	ue.Unlock()

	result := &nas.DecodeResult{Plain: []byte{0x02, 0x04, esm.MsgPDNConnectivityRequest, 0x10 | esm.RequestTypeInitial}}
	if err := srv.processESM(ue, result, zap.NewNop()); err != nil {
		t.Fatalf("processESM: %v", err)
	}
	if len(mock.csrCalls) != 1 || mock.csrCalls[0].APN != "internet" {
		t.Fatalf("CSR calls %d, want one for the default APN internet", len(mock.csrCalls))
	}
}
