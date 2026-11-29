package s1ap

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// recordingRecoveryStore is fakeRecoveryStore that records UE recovery
// record writes.
type recordingRecoveryStore struct {
	fakeRecoveryStore
	mu     sync.Mutex
	states []string
}

func (r *recordingRecoveryStore) UpsertUERecoveryRecord(_ context.Context, rec *models.UERecoveryRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = append(r.states, rec.RecoveryState)
	return nil
}

func (r *recordingRecoveryStore) lastState() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.states) == 0 {
		return ""
	}
	return r.states[len(r.states)-1]
}

// nextEMMReject returns the message type and cause of the next EMM reject
// sent on ch, plain or protected.
func nextEMMReject(t *testing.T, ch chan []byte, within time.Duration) (msgType, cause uint8) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			t.Fatal("no EMM reject sent")
		}
		_, nasPDU, ok := nextS1AP(t, ch, left)
		if !ok {
			t.Fatal("no EMM reject sent")
		}
		plain := nasPDU
		if len(nasPDU) > 6 && nasPDU[0]>>4 != 0 {
			plain = nasPDU[6:]
		}
		if len(plain) >= 3 && (plain[1] == emm.MsgServiceReject || plain[1] == emm.MsgTrackingAreaUpdateReject) {
			return plain[1], plain[2]
		}
	}
}

func emmState(ue *uecontext.Context) emm.EMMState {
	ue.Lock()
	defer ue.Unlock()
	return ue.EMMState
}

// V3a: a UE recovered after an MME restart has no S-GW S1-U tunnel. Its
// protected TAU gets #10, its recovered session is deleted, and once the
// S-GW answers the context is gone and the record marked detached.
func TestRecoveredUEProtectedTAURejectedImplicitlyDetached(t *testing.T) {
	srv := newTAUTestServer()
	srv.recoveryPersistent = true
	mock := &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
	srv.s11 = mock
	const addr = "10.10.97.1:36412"
	ch := setupSendCapture(srv, addr)

	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x2468}
	gutiStr := uecontext.SerialiseGUTI(guti)
	rec := testGUTIRecord("001010000000066", gutiStr, models.RecoveryStateDisconnected)
	rec.NASIntegrityAlg, rec.NASCipheringAlg = 0, 0
	store := &recordingRecoveryStore{fakeRecoveryStore: fakeRecoveryStore{ueRec: rec, sessions: []models.SessionRecoveryRecord{{
		IMSI: rec.IMSI, APN: "internet", DefaultEBI: 5, MMES11TEID: 0x1000, SGWS11TEID: 0x2000, SGWS11IP: "10.0.0.1:2123",
	}}}}
	srv.store = store

	protected, err := nas.EncodeIntegrityProtected(buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, guti), 0, nil, rec.UplinkNASCount+1)
	if err != nil {
		t.Fatal(err)
	}
	srv.handleIdleTAUMessage(newTempUE(srv, addr, 4100), nil, protected)

	if msg, cause := nextEMMReject(t, ch, 300*time.Millisecond); msg != emm.MsgTrackingAreaUpdateReject || cause != emm.CauseImplicitlyDetached {
		t.Fatalf("got msg %#x cause %d, want TAU Reject #10", msg, cause)
	}
	ue, ok := srv.ueManager.GetByIMSI(rec.IMSI)
	if !ok {
		t.Fatal("recovered UE missing before the session is deleted")
	}
	dsrs := mock.deleteSessions()
	if len(dsrs) != 1 || dsrs[0].SGWC_TEID != 0x2000 {
		t.Fatalf("DSRs %+v, want one for the recovered session", dsrs)
	}
	ue.Lock()
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	srv.HandleDSRResult(mmeID, 5, nil)

	waitFor(t, "context removed", func() bool { _, ok := srv.ueManager.GetByIMSI(rec.IMSI); return !ok })
	waitFor(t, "record marked detached", func() bool { return store.lastState() == models.RecoveryStateDetached })
}

// V3a: Service Request from a UE without a user plane gets #10 (not the
// unprotected #40 a UE discards) and the UE is detached.
func TestServiceRequestWithoutUserPlaneRejectedImplicitlyDetached(t *testing.T) {
	srv := newTAUTestServer()
	mock := &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
	srv.s11 = mock
	const addr = "10.10.97.2:36412"
	ch := setupSendCapture(srv, addr)
	ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	ue.Lock()
	ue.ENBGlobalID = ""
	ue.SGWU_TEID, ue.SGWU_IP = 0, nil
	ue.Unlock()

	srv.handleServiceRequest(newTempUE(srv, addr, 4200), mmec, mtmsi, nil, true, nil, buildSRPDU(1))

	if msg, cause := nextEMMReject(t, ch, 300*time.Millisecond); msg != emm.MsgServiceReject || cause != emm.CauseImplicitlyDetached {
		t.Fatalf("got msg %#x cause %d, want Service Reject #10", msg, cause)
	}
	if dsrs := mock.deleteSessions(); len(dsrs) != 1 || dsrs[0].SGWC_TEID != 0xCCDD3344 {
		t.Fatalf("DSRs %+v, want the UE's session deleted", dsrs)
	}
	if st := emmState(ue); st == emm.StateRegistered {
		t.Fatalf("EMM state %v, want detaching", st)
	}
}

// V3a: a Service Request whose short MAC fails changes nothing.
func TestServiceRequestWithoutUserPlaneBadMACKeepsUE(t *testing.T) {
	srv := newTAUTestServer()
	mock := &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
	srv.s11 = mock
	const addr = "10.10.97.3:36412"
	ch := setupSendCapture(srv, addr)
	ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	ue.Lock()
	ue.ENBGlobalID = ""
	ue.SGWU_TEID, ue.SGWU_IP = 0, nil
	ue.Unlock()

	srv.handleServiceRequest(newTempUE(srv, addr, 4300), mmec, mtmsi, nil, true, nil, []byte{0xC7, 0x01, 0x12, 0x34})

	if msg, cause := nextEMMReject(t, ch, 300*time.Millisecond); msg != emm.MsgServiceReject || cause != emm.CauseUEIdentityCannotBeDerived {
		t.Fatalf("got msg %#x cause %d, want Service Reject #9", msg, cause)
	}
	if dsrs := mock.deleteSessions(); len(dsrs) != 0 {
		t.Fatalf("DSRs %+v, want none", dsrs)
	}
	if st := emmState(ue); st != emm.StateRegistered {
		t.Fatalf("EMM state %v, want registered", st)
	}
}

// V3a: Extended Service Request without a user plane, integrity verified.
func TestExtendedServiceRequestWithoutUserPlaneRejectedImplicitlyDetached(t *testing.T) {
	srv := newTAUTestServer()
	mock := &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
	srv.s11 = mock
	const addr = "10.10.97.4:36412"
	ch := setupSendCapture(srv, addr)
	ue, guti := makeRegisteredUEWithNullKeys(srv, addr)
	ue.Lock()
	ue.SetECMState(emm.ECMIdle)
	ue.ENBGlobalID, ue.ENBS1APID = "", 0
	ue.APN, ue.DefaultEBI, ue.SGWC_TEID, ue.SGWAddress = "internet", 5, 0x5555, "10.0.0.1:2123"
	ue.SGWU_TEID = 0
	ue.Unlock()

	body := append([]byte{0x08}, guti.Encode()...) // packet services via S1
	plain := append([]byte{emm.PDEPSMobilityMgmt, emm.MsgExtendedServiceRequest}, body...)
	protected, err := nas.EncodeIntegrityProtected(plain, 0, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	srv.handleInitialUEExtendedServiceRequest(newTempUE(srv, addr, 4400), nil, body, protected)

	if msg, cause := nextEMMReject(t, ch, 300*time.Millisecond); msg != emm.MsgServiceReject || cause != emm.CauseImplicitlyDetached {
		t.Fatalf("got msg %#x cause %d, want Service Reject #10", msg, cause)
	}
	if dsrs := mock.deleteSessions(); len(dsrs) != 1 || dsrs[0].SGWC_TEID != 0x5555 {
		t.Fatalf("DSRs %+v, want the UE's session deleted", dsrs)
	}
}

// V3a: an Extended Service Request that is not integrity protected keeps
// the old reject and changes nothing.
func TestExtendedServiceRequestWithoutUserPlaneUnverifiedKeepsUE(t *testing.T) {
	srv := newTAUTestServer()
	mock := &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
	srv.s11 = mock
	const addr = "10.10.97.5:36412"
	ch := setupSendCapture(srv, addr)
	ue, guti := makeRegisteredUEWithNullKeys(srv, addr)
	ue.Lock()
	ue.SetECMState(emm.ECMIdle)
	ue.ENBGlobalID, ue.ENBS1APID = "", 0
	ue.DefaultEBI, ue.SGWC_TEID, ue.SGWU_TEID = 5, 0x5555, 0
	ue.Unlock()

	body := append([]byte{0x08}, guti.Encode()...)
	plain := append([]byte{emm.PDEPSMobilityMgmt, emm.MsgExtendedServiceRequest}, body...)
	srv.handleInitialUEExtendedServiceRequest(newTempUE(srv, addr, 4500), nil, body, plain)

	if msg, cause := nextEMMReject(t, ch, 300*time.Millisecond); msg != emm.MsgServiceReject || cause != emm.CauseNoEPSBearerContextActivated {
		t.Fatalf("got msg %#x cause %d, want Service Reject #40", msg, cause)
	}
	if dsrs := mock.deleteSessions(); len(dsrs) != 0 {
		t.Fatalf("DSRs %+v, want none", dsrs)
	}
	if st := emmState(ue); st != emm.StateRegistered {
		t.Fatalf("EMM state %v, want registered", st)
	}
}

// V3b: a resume that selects no bearer answers with a protected Service
// Reject #10 on the new connection and releases it, instead of silence.
func TestServiceRequestZeroBearerResumeRejected(t *testing.T) {
	srv := newTAUTestServer()
	mock := &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
	srv.s11 = mock
	const addr = "10.10.97.6:36412"
	ch := setupSendCapture(srv, addr)
	ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	ue.Lock()
	ue.ENBGlobalID = ""
	ue.SGWU_IP = nil // tunnel incomplete: nothing can be set up
	ue.Unlock()

	srv.handleServiceRequest(newTempUE(srv, addr, 4600), mmec, mtmsi, nil, true, nil, buildSRPDU(1))

	sawReject, sawRelease := false, false
	deadline := time.Now().Add(500 * time.Millisecond)
	for (!sawReject || !sawRelease) && time.Now().Before(deadline) {
		proc, nasPDU, ok := nextS1AP(t, ch, time.Until(deadline))
		if !ok {
			break
		}
		switch proc {
		case pdu.ProcDownlinkNASTransport:
			if len(nasPDU) >= 9 && nasPDU[0]>>4 != 0 && nasPDU[7] == emm.MsgServiceReject && nasPDU[8] == emm.CauseImplicitlyDetached {
				sawReject = true
			}
		case pdu.ProcUEContextRelease:
			sawRelease = true
		case pdu.ProcInitialContextSetup:
			t.Fatal("Initial Context Setup sent with no bearers")
		}
	}
	if !sawReject || !sawRelease {
		t.Fatalf("protected Service Reject #10 seen=%v, release seen=%v", sawReject, sawRelease)
	}
	if dsrs := mock.deleteSessions(); len(dsrs) != 1 {
		t.Fatalf("DSRs %+v, want the UE's session deleted", dsrs)
	}
}
