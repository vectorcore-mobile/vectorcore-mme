package s1ap

import (
	"net"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gateway"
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

// M1 + M1a interim guard: an attach with request type "handover" gets HI
// only when the attach PDN (always the subscription default APN today) is
// the APN the UE meant (TS 23.401 §5.3.2.1 step 12).
func TestAttachHandoverIndicationGuard(t *testing.T) {
	for _, tc := range []struct {
		name            string
		requestType     uint8
		requestedAPN    string
		esmInfoTransfer bool
		wantHI          bool
		wantGuard       string
	}{
		{"initial request", esm.RequestTypeInitial, "", false, false, ""},
		{"handover without APN uses default APN", esm.RequestTypeHandover, "", false, true, ""},
		{"handover to the default APN", esm.RequestTypeHandover, "INTERNET", false, true, ""},
		{"handover to another APN", esm.RequestTypeHandover, "ims", false, false, "requested_apn_is_not_default_apn"},
		{"handover with ESM information transfer", esm.RequestTypeHandover, "", true, false, "esm_information_transfer_not_supported_on_attach"},
		{"handover of emergency bearer services", esm.RequestTypeHandoverEmergency, "", false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hi, guard := attachHandoverIndication(tc.requestType, tc.requestedAPN, tc.esmInfoTransfer, "internet")
			if hi != tc.wantHI || guard != tc.wantGuard {
				t.Fatalf("got hi=%t guard=%q, want hi=%t guard=%q", hi, guard, tc.wantHI, tc.wantGuard)
			}
		})
	}
}

func TestAttachCreateSessionHandoverIndication(t *testing.T) {
	for _, tc := range []struct {
		name            string
		requestType     uint8
		requestedAPN    string
		wantHI          bool
		wantRequestType uint8 // kept for the attach PDN / Modify Bearer
	}{
		{"initial request", esm.RequestTypeInitial, "", false, esm.RequestTypeInitial},
		{"handover to default APN", esm.RequestTypeHandover, "", true, esm.RequestTypeHandover},
		{"handover to non-default APN is withheld", esm.RequestTypeHandover, "ims", false, esm.RequestTypeInitial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &capturingCSRS11{}
			srv := newTestServer(mock)
			const remoteAddr = "10.0.0.31:36412"
			registerTestENBWithChan(srv, remoteAddr)
			ue := allocateTestUE(srv, remoteAddr, 0, false)
			ue.Lock()
			ue.AttachStep = uecontext.AttachStepWaitingULA
			ue.PDNRequestType = tc.requestType
			ue.PDNRequestAPN = tc.requestedAPN
			mmeUEID := ue.MMEUES1APID
			ue.Unlock()

			profile := &gateway.SubscriberProfile{
				DefaultContextID: 1,
				APNs: map[string]gateway.APNConfiguration{
					"internet": {
						ContextIdentifier: 1,
						ServiceSelection:  "internet",
						PDNType:           gtpv2.PDNTypeIPv4,
						QCI:               9,
						ARPPriority:       8,
						APNAMBRDown:       512,
						APNAMBRUp:         384,
					},
				},
				UEAMBRDown: 256,
				UEAMBRUp:   1024,
			}
			srv.HandleULAResultWithSubscriberProfile(mmeUEID, "15551234567", profile, nil)

			if len(mock.csrCalls) != 1 {
				t.Fatalf("CSR calls got %d, want 1", len(mock.csrCalls))
			}
			if got := mock.csrCalls[0].HandoverIndication; got != tc.wantHI {
				t.Fatalf("CSR HandoverIndication got %t, want %t", got, tc.wantHI)
			}
			ue.Lock()
			got := ue.PDNRequestType
			ue.Unlock()
			if got != tc.wantRequestType {
				t.Fatalf("attach request type after CSR got %d, want %d", got, tc.wantRequestType)
			}
		})
	}
}

func TestAttachCSRResultKeepsRequestTypeOnPDN(t *testing.T) {
	srv := newTAUTestServer()
	const remoteAddr = "192.0.2.21:36412"
	setupSendCapture(srv, remoteAddr)
	ue := setupAttachAcceptTestUE(t, srv, remoteAddr, noDCNRUENetworkCapability, 0)
	ue.Lock()
	ue.PDNRequestType = esm.RequestTypeHandover
	ue.Unlock()

	srv.HandleCSRResult(ue.MMEUES1APID, &gtpv2.CreateSessionResponse{
		Cause:     gtpv2.CauseRequestAccepted,
		SGWC_TEID: 0x100,
		SGWC_IP:   net.ParseIP("10.0.0.2"),
		SGWU_TEID: 0x200,
		SGWU_IP:   net.ParseIP("10.0.0.3"),
		UEIPv4:    net.ParseIP("10.150.3.39"),
		EBI:       5,
	}, nil)

	ue.Lock()
	pdn := ue.PDNs["internet"]
	ue.Unlock()
	if pdn == nil || pdn.RequestType != esm.RequestTypeHandover {
		t.Fatalf("attach PDN got %+v, want request type handover", pdn)
	}
}

// TS 23.401 §5.3.2.1 step 23: the attach Modify Bearer Request carries HI
// when the attach PDN was a handover, together with CRSI.
func TestAttachModifyBearerHandoverIndication(t *testing.T) {
	for _, tc := range []struct {
		name        string
		requestType uint8
		wantHI      bool
	}{
		{"initial request", esm.RequestTypeInitial, false},
		{"handover", esm.RequestTypeHandover, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &initialAccessMBRS11{calls: make(chan gtpv2.ModifyBearerRequest, 2)}
			srv := newTestServer(mock)
			ue := initialAccessTestUE(srv, true, true)
			ue.Lock()
			ue.PDNs["internet"].RequestType = tc.requestType
			ue.Unlock()

			srv.tryStartInitialAccessModifyBearer(ue, "attach-complete")
			req := requireInitialAccessMBR(t, mock.calls)
			if req.HandoverIndication != tc.wantHI {
				t.Fatalf("attach MBR HandoverIndication got %t, want %t", req.HandoverIndication, tc.wantHI)
			}
			if !req.IncludeIndicationCRSI {
				t.Fatal("attach MBR lost CRSI")
			}
		})
	}
}

// M5b, TS 24.301 §6.5.1.6 e): the MME has no emergency configuration, so a
// standalone PDN CONNECTIVITY REQUEST for handover of emergency bearer
// services is rejected with #54 and no Create Session Request is sent.
func TestStandalonePDNConnectivityRejectsHandoverOfEmergencyBearerServices(t *testing.T) {
	mock := &capturingCSRS11{}
	srv := newTAUTestServer()
	srv.s11 = mock
	const remoteAddr = "10.0.0.25:36412"
	ch := setupSendCapture(srv, remoteAddr)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.IMSI = "311435300070599"
	ue.ENBGlobalID = remoteAddr
	ue.ENBS1APID = 225
	ue.KNASint = make([]byte, 16)
	ue.KNASenc = make([]byte, 16)
	ue.ECMState = emm.ECMConnected
	ue.SubscriberAPNs = []string{"ims"}
	ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
		"ims": {ServiceSelection: "ims", PDNType: gtpv2.PDNTypeIPv4, QCI: 5, ARPPriority: 1},
	}
	ue.Unlock()

	result := &nas.DecodeResult{Plain: []byte{
		0x02, 0x07, esm.MsgPDNConnectivityRequest, 0x10 | esm.RequestTypeHandoverEmergency,
	}}
	if err := srv.processESM(ue, result, zap.NewNop()); err != nil {
		t.Fatalf("processESM: %v", err)
	}
	if len(mock.csrCalls) != 0 {
		t.Fatalf("CSR calls got %d, want 0", len(mock.csrCalls))
	}
	var raw []byte
	select {
	case raw = <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no PDN Connectivity Reject sent")
	}
	plain := decodeDownlinkNASFromRawPDU(t, raw)[6:]
	if got, want := plain[1], uint8(0x07); got != want {
		t.Fatalf("reject PTI got %#x, want %#x", got, want)
	}
	if got, want := plain[2], esm.MsgPDNConnectivityReject; got != want {
		t.Fatalf("reject msg type got %#x, want %#x", got, want)
	}
	if got, want := plain[3], uint8(54); got != want {
		t.Fatalf("ESM cause got %d, want 54", got)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.PendingPDN != nil || len(ue.EBIReservations) != 0 {
		t.Fatalf("reject left state: PendingPDN=%+v reservations=%v", ue.PendingPDN, ue.EBIReservations)
	}
}

// M5b, TS 24.301 §5.5.1.2.5 + §6.5.1.6 e): on attach the same case is ATTACH
// REJECT #19 "ESM failure" carrying PDN CONNECTIVITY REJECT #54.
func TestAttachRejectsHandoverOfEmergencyBearerServices(t *testing.T) {
	mock := &capturingCSRS11{}
	srv := newTestServer(mock)
	const remoteAddr = "10.0.0.32:36412"
	ch := registerTestENBWithChan(srv, remoteAddr)
	ue := allocateTestUE(srv, remoteAddr, 0, false)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.PDNRequestPTI = 3
	ue.PDNRequestType = esm.RequestTypeHandoverEmergency
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()

	profile := &gateway.SubscriberProfile{
		DefaultContextID: 1,
		APNs: map[string]gateway.APNConfiguration{
			"internet": {
				ContextIdentifier: 1,
				ServiceSelection:  "internet",
				PDNType:           gtpv2.PDNTypeIPv4,
				QCI:               9,
				ARPPriority:       8,
				APNAMBRDown:       512,
				APNAMBRUp:         384,
			},
		},
		UEAMBRDown: 256,
		UEAMBRUp:   1024,
	}
	srv.HandleULAResultWithSubscriberProfile(mmeUEID, "15551234567", profile, nil)

	if len(mock.csrCalls) != 0 {
		t.Fatalf("CSR calls got %d, want 0", len(mock.csrCalls))
	}
	var raw []byte
	select {
	case raw = <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no Attach Reject sent")
	}
	gotNAS := decodeDownlinkNASFromRawPDU(t, raw)
	if got, want := gotNAS[1], uint8(emm.MsgAttachReject); got != want {
		t.Fatalf("NAS msg type got %#x, want %#x", got, want)
	}
	if got, want := gotNAS[2], uint8(19); got != want {
		t.Fatalf("EMM cause got %d, want 19 (ESM failure)", got)
	}
	if got, want := gotNAS[3], uint8(0x78); got != want {
		t.Fatalf("ESM message container IEI got %#x, want %#x", got, want)
	}
	esmLen := int(gotNAS[4])<<8 | int(gotNAS[5])
	esmContainer := gotNAS[6 : 6+esmLen]
	if got, want := esmContainer[1], uint8(3); got != want {
		t.Fatalf("PDN Connectivity Reject PTI got %d, want 3", got)
	}
	if got, want := esmContainer[2], esm.MsgPDNConnectivityReject; got != want {
		t.Fatalf("ESM message type got %#x, want %#x", got, want)
	}
	if got, want := esmContainer[3], uint8(54); got != want {
		t.Fatalf("ESM cause got %d, want 54", got)
	}
	if _, ok := srv.ueManager.GetByMMEID(mmeUEID); ok {
		t.Fatal("UE still present after attach reject")
	}
}

func handoverSelector(requireSubscribedPGW bool) *gateway.Selector {
	return gateway.NewSelector(config.Config{
		NF: config.NFConfig{MCC: "311", MNC: "435"},
		GatewaySelection: config.GatewaySelectionConfig{
			SGW: config.GatewaySelectionSGWConfig{SGWAddress: "10.90.250.59:2123"},
			PGW: config.GatewaySelectionPGWConfig{
				PGWAddress:                    "10.90.250.99:2123",
				PreferS6AStatic:               false,
				HandoverRequiresSubscribedPGW: requireSubscribedPGW,
			},
		},
	}, zap.NewNop())
}

// M5: a handover PDN connection goes to the HSS PGW (even with
// prefer_s6a_static off); without one it is rejected with #54 when
// handover_requires_subscribed_pgw is on, else normal selection with HI.
func TestStandalonePDNConnectivityHandoverPGWSelection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		require    bool
		hssPGW     net.IP
		wantReject bool
		wantPGW    string
	}{
		{"HSS PGW used", true, net.ParseIP("10.90.250.92"), false, "10.90.250.92"},
		{"no HSS PGW, option off, fallback", false, nil, false, "10.90.250.99"},
		{"no HSS PGW, option on, reject #54", true, nil, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &capturingCSRS11{}
			srv := newTAUTestServer()
			srv.s11 = mock
			srv.gatewaySel = handoverSelector(tc.require)
			const remoteAddr = "10.0.0.26:36412"
			ch := setupSendCapture(srv, remoteAddr)
			ue := srv.ueManager.Allocate()
			ue.Lock()
			ue.IMSI = "311435300070599"
			ue.ENBGlobalID = remoteAddr
			ue.ENBS1APID = 226
			ue.KNASint = make([]byte, 16)
			ue.KNASenc = make([]byte, 16)
			ue.ECMState = emm.ECMConnected
			ue.SubscriberAPNs = []string{"ims"}
			ue.SubscriberAPNConfigs = map[string]uecontext.SubscriberAPNConfig{
				"ims": {ServiceSelection: "ims", PDNType: gtpv2.PDNTypeIPv4, QCI: 5, ARPPriority: 1,
					APNAMBRUp: 100_000, APNAMBRDown: 100_000, MIPHomeAgentAddresses: []net.IP{tc.hssPGW}},
			}
			ue.Unlock()

			result := &nas.DecodeResult{Plain: []byte{
				0x02, 0x04, esm.MsgPDNConnectivityRequest, 0x10 | esm.RequestTypeHandover,
				0x28, 0x04, 0x03, 'i', 'm', 's',
			}}
			if err := srv.processESM(ue, result, zap.NewNop()); err != nil {
				t.Fatalf("processESM: %v", err)
			}
			if tc.wantReject {
				if len(mock.csrCalls) != 0 {
					t.Fatalf("CSR calls got %d, want 0", len(mock.csrCalls))
				}
				var raw []byte
				select {
				case raw = <-ch:
				case <-time.After(100 * time.Millisecond):
					t.Fatal("no PDN Connectivity Reject sent")
				}
				plain := decodeDownlinkNASFromRawPDU(t, raw)[6:]
				if plain[2] != esm.MsgPDNConnectivityReject || plain[3] != 54 {
					t.Fatalf("reject got type %#x cause %d, want PDN Connectivity Reject #54", plain[2], plain[3])
				}
				ue.Lock()
				defer ue.Unlock()
				if ue.PendingPDN != nil || len(ue.EBIReservations) != 0 {
					t.Fatalf("reject left state: PendingPDN=%+v reservations=%v", ue.PendingPDN, ue.EBIReservations)
				}
				return
			}
			if len(mock.csrCalls) != 1 {
				t.Fatalf("CSR calls got %d, want 1", len(mock.csrCalls))
			}
			csr := mock.csrCalls[0]
			if csr.PGWIP.String() != tc.wantPGW || !csr.HandoverIndication {
				t.Fatalf("CSR PGW %s HI %t, want PGW %s with HI", csr.PGWIP, csr.HandoverIndication, tc.wantPGW)
			}
			ue.Lock()
			fromHSS := ue.PendingPDN != nil && ue.PendingPDN.PGWFromHSS
			ue.Unlock()
			if want := tc.hssPGW != nil; fromHSS != want {
				t.Fatalf("PendingPDN PGWFromHSS = %t, want %t", fromHSS, want)
			}
		})
	}
}

// M5a on attach: ATTACH REJECT #19 with PDN CONNECTIVITY REJECT #54.
func TestAttachHandoverWithoutHSSPGWRejected(t *testing.T) {
	mock := &capturingCSRS11{}
	srv := newTestServer(mock)
	srv.gatewaySel = handoverSelector(true)
	const remoteAddr = "10.0.0.33:36412"
	ch := registerTestENBWithChan(srv, remoteAddr)
	ue := allocateTestUE(srv, remoteAddr, 0, false)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.PDNRequestPTI = 2
	ue.PDNRequestType = esm.RequestTypeHandover
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()

	profile := &gateway.SubscriberProfile{
		DefaultContextID: 1,
		APNs: map[string]gateway.APNConfiguration{
			"internet": {ContextIdentifier: 1, ServiceSelection: "internet", PDNType: gtpv2.PDNTypeIPv4,
				QCI: 9, ARPPriority: 8, APNAMBRDown: 512, APNAMBRUp: 384},
		},
		UEAMBRDown: 256,
		UEAMBRUp:   1024,
	}
	srv.HandleULAResultWithSubscriberProfile(mmeUEID, "15551234567", profile, nil)

	if len(mock.csrCalls) != 0 {
		t.Fatalf("CSR calls got %d, want 0", len(mock.csrCalls))
	}
	var raw []byte
	select {
	case raw = <-ch:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("no Attach Reject sent")
	}
	gotNAS := decodeDownlinkNASFromRawPDU(t, raw)
	if gotNAS[1] != emm.MsgAttachReject || gotNAS[2] != 19 {
		t.Fatalf("got NAS type %#x cause %d, want ATTACH REJECT #19", gotNAS[1], gotNAS[2])
	}
	esmLen := int(gotNAS[4])<<8 | int(gotNAS[5])
	esmContainer := gotNAS[6 : 6+esmLen]
	if esmContainer[1] != 2 || esmContainer[2] != esm.MsgPDNConnectivityReject || esmContainer[3] != 54 {
		t.Fatalf("ESM container % x, want PDN Connectivity Reject PTI 2 #54", esmContainer)
	}
	if _, ok := srv.ueManager.GetByMMEID(mmeUEID); ok {
		t.Fatal("UE still present after attach reject")
	}
}
