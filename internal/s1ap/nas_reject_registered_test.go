package s1ap

import (
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

// dsrCaptureS11 records Delete Session Requests; it has no RABR, so a
// preserved release sends its UE Context Release Command at once.
type dsrCaptureS11 struct {
	*mbrMockS11
	mu   sync.Mutex
	dsrs []*gtpv2.DeleteSessionRequest
}

func (m *dsrCaptureS11) SendDSR(_ uint32, req *gtpv2.DeleteSessionRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dsrs = append(m.dsrs, req)
	return nil
}

func (m *dsrCaptureS11) deleteSessions() []*gtpv2.DeleteSessionRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*gtpv2.DeleteSessionRequest(nil), m.dsrs...)
}

func newTempUE(srv *Server, addr string, enbUEID uint32) *uecontext.Context {
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBS1APID = enbUEID
	ue.ENBGlobalID = addr
	ue.Unlock()
	return ue
}

func TestServiceRequestLostResumeRaceReleasesLosingConnection(t *testing.T) {
	srv := newTAUTestServer()
	srv.s11 = &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
	const addr = "10.10.80.1:36412"
	ch := setupSendCapture(srv, addr)
	realUE, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)

	srv.handleServiceRequest(newTempUE(srv, addr, 302), mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	if proc, _, ok := nextS1AP(t, ch, 300*time.Millisecond); !ok || proc != pdu.ProcInitialContextSetup {
		t.Fatalf("first Service Request: proc %d (ok=%v), want Initial Context Setup", proc, ok)
	}

	loser := newTempUE(srv, addr, 303)
	srv.handleServiceRequest(loser, mmec, mtmsi, nil, true, nil, buildSRPDU(2))
	expectRejectThenRelease(t, ch, emm.MsgServiceReject, loser.MMEUES1APID, 303, ies.CauseNASNormalRelease)

	// The losing connection's Release Complete is absorbed and the winning
	// binding is untouched.
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(loser.MMEUES1APID, 303))
	if raw, ok := waitMsg(ch, 60*time.Millisecond); ok {
		t.Fatalf("unexpected S1AP after the losing connection's Release Complete: proc %d", decodeProcCode(raw))
	}
	realUE.Lock()
	defer realUE.Unlock()
	if realUE.ENBS1APID != 302 || realUE.AttachStep != uecontext.AttachStepWaitingICSRespSR {
		t.Fatalf("winning binding disturbed: enb_ue_id=%d attach_step=%d", realUE.ENBS1APID, realUE.AttachStep)
	}
}

func TestServiceRequestIncompletePolicyReleasesToIdle(t *testing.T) {
	srv := newTAUTestServer()
	srv.s11 = &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
	const addr = "10.10.80.2:36412"
	ch := setupSendCapture(srv, addr)
	realUE, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	realUE.Lock()
	cfg := realUE.SubscriberAPNConfigs["internet"]
	cfg.APNAMBRUp = 0 // incomplete retained policy
	realUE.SubscriberAPNConfigs["internet"] = cfg
	realUE.Unlock()

	temp := newTempUE(srv, addr, 318)
	srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	expectRejectThenRelease(t, ch, emm.MsgServiceReject, realUE.MMEUES1APID, 318, ies.CauseNASNormalRelease)
	if !ueRemoved(srv, temp) {
		t.Fatal("temporary context kept")
	}
	realUE.Lock()
	if realUE.EMMState != emm.StateRegistered || !realUE.S1ReleasePending || realUE.S1ReleaseENBID != 318 {
		t.Fatalf("before Release Complete: emm=%s release_pending=%v release_enb=%d",
			realUE.EMMState, realUE.S1ReleasePending, realUE.S1ReleaseENBID)
	}
	realUE.Unlock()

	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(realUE.MMEUES1APID, 318))
	if raw, ok := waitMsg(ch, 60*time.Millisecond); ok {
		t.Fatalf("unexpected S1AP after Release Complete: proc %d", decodeProcCode(raw))
	}
	realUE.Lock()
	defer realUE.Unlock()
	if realUE.ECMState != emm.ECMIdle || realUE.ENBGlobalID != "" || realUE.ENBS1APID != 0 || realUE.EMMState != emm.StateRegistered {
		t.Fatalf("after Release Complete: ecm=%s enb=%q/%d emm=%s, want idle, unbound, registered",
			realUE.ECMState, realUE.ENBGlobalID, realUE.ENBS1APID, realUE.EMMState)
	}
	if ueRemoved(srv, realUE) {
		t.Fatal("registered UE removed after a Service Reject")
	}
}

func TestConnectedTAURejectTANotAllowedDetachesLocally(t *testing.T) {
	srv := newTAUTestServer()
	mock := &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
	srv.s11 = mock
	srv.nfCfg.TAIList = []config.TAIItem{{MCC: "001", MNC: "01", TAC: 1}}
	const addr = "10.10.80.3:36412"
	ch := setupSendCapture(srv, addr)
	ue := makeConnectedUEWithBearer(srv, addr)
	ue.Lock()
	ue.TAI = &emm.TAI{PLMN: [3]byte{0x00, 0xF1, 0x10}, TAC: 0x7777} // not served
	ue.KNASint, ue.KNASenc = nil, nil                               // plain NAS for the test
	ue.Unlock()
	srv.ueManager.Register(ue)

	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x0A0B0C0D}
	tauPDU := buildPlainTAUNASPDU(emm.EPSUpdateTypeTA, guti)
	if err := srv.processTrackingAreaUpdate(ue, tauPDU[2:], zap.NewNop()); err != nil {
		t.Fatalf("processTrackingAreaUpdate: %v", err)
	}
	expectRejectThenRelease(t, ch, emm.MsgTrackingAreaUpdateReject, ue.MMEUES1APID, 100, ies.CauseNASNormalRelease)
	if n := len(mock.deleteSessions()); n != 1 {
		t.Fatalf("Delete Session Requests = %d, want 1", n)
	}
	ue.Lock()
	if ue.EMMState != emm.StateDeregisteredInitiated || !ue.DetachS1ReleasePending {
		t.Fatalf("emm=%s detach_release_pending=%v, want DEREGISTERED-INITIATED awaiting Release Complete", ue.EMMState, ue.DetachS1ReleasePending)
	}
	ue.Unlock()
	if ueRemoved(srv, ue) {
		t.Fatal("context removed before UE Context Release Complete")
	}

	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 100))
	if !ueRemoved(srv, ue) {
		t.Fatal("deregistered UE kept after UE Context Release Complete")
	}
}

// downlinkNASRoute decodes the MME/eNB UE S1AP IDs of a Downlink NAS Transport.
func downlinkNASRoute(t *testing.T, raw []byte) (uint32, uint32) {
	t.Helper()
	msg, err := pdu.Decode(raw)
	if err != nil || msg.ProcedureCode != pdu.ProcDownlinkNASTransport {
		t.Fatalf("not a Downlink NAS Transport: %v", err)
	}
	ieList, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("IEs: %v", err)
	}
	var mme, enb uint32
	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mme, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			enb, _ = ies.DecodeENBUEApID(ie.Value)
		}
	}
	return mme, enb
}

func TestSendDownlinkNASTransportHonoursExplicitRoute(t *testing.T) {
	srv := newTAUTestServer()
	const bound, other = "10.10.80.4:36412", "10.10.80.5:36412"
	boundCh := setupSendCapture(srv, bound)
	otherCh := setupSendCapture(srv, other)
	ue := newTempUE(srv, bound, 500)
	nasPDU := emm.EncodeServiceReject(emm.CauseNetworkFailure)

	// Route equal to the binding: normal path.
	if err := srv.sendDownlinkNASTransport(bound, ue.MMEUES1APID, 500, nasPDU); err != nil {
		t.Fatalf("bound route: %v", err)
	}
	raw, ok := waitMsg(boundCh, 200*time.Millisecond)
	if !ok {
		t.Fatal("nothing sent on the bound route")
	}
	if mme, enb := downlinkNASRoute(t, raw); mme != ue.MMEUES1APID || enb != 500 {
		t.Fatalf("bound route IDs %d/%d", mme, enb)
	}

	// A different connection of the same UE: sent there, not to the binding.
	if err := srv.sendDownlinkNASTransport(other, ue.MMEUES1APID, 501, nasPDU); err != nil {
		t.Fatalf("other route: %v", err)
	}
	raw, ok = waitMsg(otherCh, 200*time.Millisecond)
	if !ok {
		t.Fatal("nothing sent on the explicit route")
	}
	if mme, enb := downlinkNASRoute(t, raw); mme != ue.MMEUES1APID || enb != 501 {
		t.Fatalf("explicit route IDs %d/%d, want %d/501", mme, enb, ue.MMEUES1APID)
	}
	if raw, ok := waitMsg(boundCh, 40*time.Millisecond); ok {
		t.Fatalf("message leaked to the bound connection: proc %d", decodeProcCode(raw))
	}

	// Context already removed: still delivered on the explicit route.
	srv.ueManager.Remove(ue)
	if err := srv.sendDownlinkNASTransport(bound, ue.MMEUES1APID, 500, nasPDU); err != nil {
		t.Fatalf("removed context: %v", err)
	}
	if _, ok := waitMsg(boundCh, 200*time.Millisecond); !ok {
		t.Fatal("nothing sent for a removed context with an explicit route")
	}
}
