package s1ap

import (
	"net"
	"testing"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// TS 23.401 §5.10.2 step 2 / TS 29.274 Table 7.2.1-1: a standalone PDN
// CONNECTIVITY REQUEST with request type "handover" (non-3GPP access →
// E-UTRAN) is sent on S11 with Handover Indication; other request types are
// not.
func TestStandalonePDNConnectivityHandoverIndicationInCSR(t *testing.T) {
	for _, tc := range []struct {
		name        string
		requestType uint8
		wantHI      bool
	}{
		{"initial request", esm.RequestTypeInitial, false},
		{"handover", esm.RequestTypeHandover, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &capturingCSRS11{}
			srv := newTestServer(mock)
			ue := srv.ueManager.Allocate()
			ue.Lock()
			ue.IMSI = "311435300070599"
			ue.APN = "internet"
			ue.SubscriberAPNs = []string{"ims"}
			ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
				"ims": {
					ServiceSelection: "ims",
					PDNType:          gtpv2.PDNTypeIPv4,
					QCI:              5,
					ARPPriority:      1,
					APNAMBRUp:        100_000,
					APNAMBRDown:      100_000,
				},
			}
			ue.Unlock()

			// PDN type IPv4 (high nibble) | request type (low nibble),
			// as the lab UE sent it (TS 24.301 §8.3.20.1).
			result := &nas.DecodeResult{Plain: []byte{
				0x02, 0x01, esm.MsgPDNConnectivityRequest, 0x10 | tc.requestType,
				0x28, 0x04, 0x03, 'i', 'm', 's',
			}}
			if err := srv.processESM(ue, result, zap.NewNop()); err != nil {
				t.Fatalf("processESM: %v", err)
			}
			if len(mock.csrCalls) != 1 {
				t.Fatalf("CSR calls got %d, want 1", len(mock.csrCalls))
			}
			if got := mock.csrCalls[0].HandoverIndication; got != tc.wantHI {
				t.Fatalf("CSR HandoverIndication got %t, want %t", got, tc.wantHI)
			}
			ue.Lock()
			pending := ue.PendingPDN
			ue.Unlock()
			if pending == nil || pending.RequestType != tc.requestType {
				t.Fatalf("PendingPDN request type got %+v, want %d", pending, tc.requestType)
			}
		})
	}
}

// TS 23.401 §5.10.2 step 13 / TS 29.274 Table 7.2.7-1: the Modify Bearer
// Request after the default bearer of a handover PDN connection is set up
// carries Handover Indication, together with CRSI.
func TestStandalonePDNConnectivityHandoverIndicationInMBR(t *testing.T) {
	for _, tc := range []struct {
		name        string
		requestType uint8
		wantHI      bool
	}{
		{"initial request", esm.RequestTypeInitial, false},
		{"handover", esm.RequestTypeHandover, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &capturingMBRS11{}
			srv := newTestServer(mock)
			ue := srv.ueManager.Allocate()
			ue.Lock()
			ue.IMSI = "311435300070599"
			ue.TAI = &emm.TAI{PLMN: [3]byte{0x13, 0x51, 0x34}, TAC: 1}
			ue.ECGIPLMN = [3]byte{0x13, 0x51, 0x34}
			ue.ECGIECI = 0x05300c81
			ue.PDNs = map[string]*uecontext.PDNContext{
				"ims": {
					APN:          "ims",
					RequestType:  tc.requestType,
					DefaultEBI:   6,
					SGWAddress:   "10.90.250.59:2123",
					SGWC_TEID:    0x06f718d5,
					LocalS11TEID: 0x00000002,
				},
			}
			ue.Unlock()

			srv.completeIMSDefaultERABSetupForBearer(ue, ERABSetupResult{
				EBI:        6,
				Success:    true,
				ENBS1UTEID: 0x312e2aef,
				ENBS1UIPv4: net.ParseIP("192.168.105.247").To4(),
			}, srv.log)
			if err := srv.handleStandaloneBearerAccept(ue, &esm.ActivateDefaultEPSBearerContextAccept{EPSBearerID: 6}, srv.log); err != nil {
				t.Fatalf("handleStandaloneBearerAccept: %v", err)
			}
			if len(mock.calls) != 1 {
				t.Fatalf("MBR calls got %d, want 1", len(mock.calls))
			}
			got := mock.calls[0]
			if got.HandoverIndication != tc.wantHI {
				t.Fatalf("MBR HandoverIndication got %t, want %t", got.HandoverIndication, tc.wantHI)
			}
			if !got.IncludeIndicationCRSI {
				t.Fatal("MBR lost CRSI")
			}
		})
	}
}

// M4c: the standalone fallback MBR sent when the first MBR times out
// replaces that MBR, so a handover PDN keeps HI (with CRSI) on the retry.
func TestIMSModifyBearerTimeoutFallbackKeepsHandoverIndication(t *testing.T) {
	for _, tc := range []struct {
		name        string
		requestType uint8
		wantHI      bool
	}{
		{"initial request", esm.RequestTypeInitial, false},
		{"handover", esm.RequestTypeHandover, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &capturingMBRS11{}
			srv := newTestServer(mock)
			ue := srv.ueManager.Allocate()
			ue.Lock()
			ue.IMSI = "311435300070599"
			ue.PDNs = map[string]*uecontext.PDNContext{
				"ims": {
					APN:              "ims",
					RequestType:      tc.requestType,
					DefaultEBI:       6,
					SGWAddress:       "10.90.250.59:2123",
					SGWC_TEID:        0x06f718d5,
					NASAccepted:      true,
					ERABEstablished:  true,
					ModifyBearerSent: true,
					State:            "modify-bearer-pending",
					ENBU_TEID:        0x312e2aef,
					ENBU_IP:          net.ParseIP("192.168.105.247").To4(),
				},
			}
			mmeID := ue.MMEUES1APID
			ue.Unlock()

			srv.onIMSModifyBearerTimeout(mmeID, 6)

			if len(mock.calls) != 1 {
				t.Fatalf("fallback MBR calls got %d, want 1", len(mock.calls))
			}
			got := mock.calls[0]
			if got.HandoverIndication != tc.wantHI {
				t.Fatalf("fallback MBR HandoverIndication got %t, want %t", got.HandoverIndication, tc.wantHI)
			}
			if !got.IncludeIndicationCRSI {
				t.Fatal("fallback MBR lost CRSI")
			}
		})
	}
}

// M2: with the ESM information transfer flag set the UE sends the APN later
// in an ESM INFORMATION RESPONSE; the request type from the PDN CONNECTIVITY
// REQUEST must survive that exchange so a handover still gets HI.
func TestESMInformationTransferKeepsRequestType(t *testing.T) {
	for _, tc := range []struct {
		name        string
		requestType uint8
		wantHI      bool
	}{
		{"initial request", esm.RequestTypeInitial, false},
		{"handover", esm.RequestTypeHandover, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The ESM INFORMATION REQUEST goes out as protected NAS, so this
			// UE needs an S1 binding and (null) NAS keys.
			mock := &capturingCSRS11{}
			srv := newTAUTestServer()
			srv.s11 = mock
			const remoteAddr = "10.0.0.24:36412"
			ch := setupSendCapture(srv, remoteAddr)
			ue := srv.ueManager.Allocate()
			ue.Lock()
			ue.IMSI = "311435300070599"
			ue.APN = "internet"
			ue.ENBGlobalID = remoteAddr
			ue.ENBS1APID = 224
			ue.KNASint = make([]byte, 16)
			ue.KNASenc = make([]byte, 16)
			ue.ECMState = emm.ECMConnected
			ue.SubscriberAPNs = []string{"ims"}
			ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
				"ims": {
					ServiceSelection: "ims",
					PDNType:          gtpv2.PDNTypeIPv4,
					QCI:              5,
					ARPPriority:      1,
					APNAMBRUp:        100_000,
					APNAMBRDown:      100_000,
				},
			}
			ue.Unlock()

			// PDN CONNECTIVITY REQUEST without APN, ESM information
			// transfer flag (type-1 IE 0xD, value 1) set.
			req := &nas.DecodeResult{Plain: []byte{
				0x02, 0x01, esm.MsgPDNConnectivityRequest, 0x10 | tc.requestType,
				0xD1,
			}}
			if err := srv.processESM(ue, req, zap.NewNop()); err != nil {
				t.Fatalf("processESM PDN Connectivity Request: %v", err)
			}
			if len(mock.csrCalls) != 0 {
				t.Fatalf("CSR sent before ESM Information Response")
			}
			select {
			case <-ch:
			default:
				t.Fatal("ESM Information Request not sent")
			}
			ue.Lock()
			pending := ue.PendingPDN
			ue.Unlock()
			if pending == nil || pending.State != "esm-information-pending" || pending.RequestType != tc.requestType {
				t.Fatalf("PendingPDN got %+v, want esm-information-pending with request type %d", pending, tc.requestType)
			}

			resp := &nas.DecodeResult{Plain: []byte{
				0x02, 0x01, esm.MsgESMInformationResponse,
				0x28, 0x04, 0x03, 'i', 'm', 's',
			}}
			if err := srv.processESM(ue, resp, zap.NewNop()); err != nil {
				t.Fatalf("processESM ESM Information Response: %v", err)
			}
			if len(mock.csrCalls) != 1 {
				t.Fatalf("CSR calls got %d, want 1", len(mock.csrCalls))
			}
			if got := mock.csrCalls[0].HandoverIndication; got != tc.wantHI {
				t.Fatalf("CSR HandoverIndication got %t, want %t", got, tc.wantHI)
			}
			if got := mock.csrCalls[0].APN; got != "ims" {
				t.Fatalf("CSR APN got %q, want ims", got)
			}
			ue.Lock()
			pending = ue.PendingPDN
			ue.Unlock()
			if pending == nil || pending.RequestType != tc.requestType {
				t.Fatalf("PDN after ESM information transfer got %+v, want request type %d", pending, tc.requestType)
			}
		})
	}
}
