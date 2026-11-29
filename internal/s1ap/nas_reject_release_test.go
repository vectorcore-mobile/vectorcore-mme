package s1ap

import (
	"errors"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// expectRejectThenRelease asserts the next two S1AP messages are the NAS
// reject (by EMM message type) and then a UE Context Release Command for the
// same S1 connection with the given NAS cause.
func expectRejectThenRelease(t *testing.T, ch chan []byte, wantNAS uint8, wantMME, wantENB uint32, wantCause uint8) {
	t.Helper()
	proc, nasPDU, ok := nextS1AP(t, ch, 300*time.Millisecond)
	if !ok || proc != pdu.ProcDownlinkNASTransport || len(nasPDU) < 2 || nasPDU[1] != wantNAS {
		t.Fatalf("first message: proc %d NAS %x (ok=%v), want Downlink NAS Transport with EMM type %#x", proc, nasPDU, ok, wantNAS)
	}
	raw, ok := waitMsg(ch, 300*time.Millisecond)
	if !ok {
		t.Fatal("no UE Context Release Command after the reject")
	}
	msg, err := pdu.Decode(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if msg.ProcedureCode != pdu.ProcUEContextRelease || msg.Type != pdu.PDUTypeInitiatingMessage {
		t.Fatalf("second message: type %d proc %d, want UE Context Release Command", msg.Type, msg.ProcedureCode)
	}
	mme, enb := decodeUES1APIDsFromReleaseCommand(t, msg)
	if mme != wantMME || enb != wantENB {
		t.Fatalf("release IDs = %d/%d, want %d/%d", mme, enb, wantMME, wantENB)
	}
	ieList, err := pdu.DecodeProcedureIEContainer(msg.Value)
	if err != nil {
		t.Fatalf("DecodeProcedureIEContainer: %v", err)
	}
	for _, ie := range ieList {
		if ie.ID != pdu.IECause {
			continue
		}
		group, cause, err := ies.DecodeCause(ie.Value)
		if err != nil {
			t.Fatalf("DecodeCause: %v", err)
		}
		if group != ies.CauseGroupNAS || cause != wantCause {
			t.Fatalf("release cause = group %d cause %d, want NAS/%d", group, cause, wantCause)
		}
		return
	}
	t.Fatal("UE Context Release Command without Cause")
}

func TestReleaseAfterAuthenticationReject(t *testing.T) {
	srv, _, ue, ch := newAuthFailureFixture(t)
	_ = srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseMACFailure, nil))
	expectRejectThenRelease(t, ch, emm.MsgAuthenticationReject, ue.MMEUES1APID, 77, ies.CauseNASAuthentication)
	if !ueRemoved(srv, ue) {
		t.Fatal("UE context kept")
	}
}

func TestReleaseAfterAttachReject(t *testing.T) {
	srv, _, ue, ch := newAuthFailureFixture(t)
	ue.Lock()
	ue.AttachStep = uecontext.AttachStepWaitingAIA
	ue.Unlock()
	srv.HandleAIAResult(ue.MMEUES1APID, nil, nil, nil, nil, errors.New("HSS unavailable"))
	expectRejectThenRelease(t, ch, emm.MsgAttachReject, ue.MMEUES1APID, 77, ies.CauseNASNormalRelease)
	if !ueRemoved(srv, ue) {
		t.Fatal("UE context kept")
	}
}

func TestReleaseAfterIdleTAUReject(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "10.10.70.1:36412"
	ch := setupSendCapture(srv, addr)
	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 4100
	tempUE.ENBGlobalID = addr
	tempUE.Unlock()

	unknown := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x0BAD0BAD}
	srv.handleIdleTAUMessage(tempUE, nil, buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, unknown))

	expectRejectThenRelease(t, ch, emm.MsgTrackingAreaUpdateReject, tempUE.MMEUES1APID, 4100, ies.CauseNASNormalRelease)
	if !ueRemoved(srv, tempUE) {
		t.Fatal("temporary UE context kept")
	}
}

func TestReleaseAfterServiceRejectOnTemporaryContext(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "10.10.70.2:36412"
	ch := setupSendCapture(srv, addr)
	tempUE := srv.ueManager.Allocate()
	tempUE.Lock()
	tempUE.ENBS1APID = 4200
	tempUE.ENBGlobalID = addr
	tempUE.Unlock()

	srv.handleServiceRequest(tempUE, 0xFE, 0xDEADFFFF, nil, true, nil, buildSRPDU(1))

	expectRejectThenRelease(t, ch, emm.MsgServiceReject, tempUE.MMEUES1APID, 4200, ies.CauseNASNormalRelease)
	if !ueRemoved(srv, tempUE) {
		t.Fatal("temporary UE context kept")
	}
}

func TestReleaseRejectedUEWithoutS1BindingOnlyRemoves(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "10.10.70.3:36412"
	ch := setupSendCapture(srv, addr)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBS1APID = 4300
	ue.Unlock() // no ENBGlobalID: the S1 connection is already gone

	srv.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
	if raw, ok := waitMsg(ch, 60*time.Millisecond); ok {
		t.Fatalf("S1AP sent without an S1 binding: proc %d", decodeProcCode(raw))
	}
	if !ueRemoved(srv, ue) {
		t.Fatal("UE context kept")
	}
}

func TestReleaseCompleteForRejectedUEIsIgnored(t *testing.T) {
	srv, _, ue, ch := newAuthFailureFixture(t)
	_ = srv.processNAS(ue, emm.EncodeAuthenticationFailure(emm.CauseMACFailure, nil))
	expectRejectThenRelease(t, ch, emm.MsgAuthenticationReject, ue.MMEUES1APID, 77, ies.CauseNASAuthentication)

	srv.handleUEContextReleaseComplete(afAddr, &pdu.PDU{}, []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(ue.MMEUES1APID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(77)},
	})
	if raw, ok := waitMsg(ch, 60*time.Millisecond); ok {
		t.Fatalf("unexpected S1AP after Release Complete for a removed UE: proc %d", decodeProcCode(raw))
	}
}

func releaseCompleteIDs(mmeUEID, enbUEID uint32) []pdu.ProtocolIE {
	ieList := []pdu.ProtocolIE{{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeUEID)}}
	if enbUEID != 0 {
		ieList = append(ieList, pdu.ProtocolIE{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(enbUEID)})
	}
	return ieList
}

func expectErrorIndication(t *testing.T, ch chan []byte) {
	t.Helper()
	raw, ok := waitMsg(ch, 200*time.Millisecond)
	if !ok || decodeProcCode(raw) != pdu.ProcErrorIndication {
		t.Fatalf("want Error Indication for an unknown Release Complete (got ok=%v)", ok)
	}
}

func TestReleaseCompleteForUnknownConnectionStillGetsErrorIndication(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "10.10.70.4:36412"
	ch := setupSendCapture(srv, addr)
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(999, 5))
	expectErrorIndication(t, ch)
}

func TestReleasedConnectionMatchedOnceAndByMMEIDAlone(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "10.10.70.5:36412"
	ch := setupSendCapture(srv, addr)
	ue := srv.ueManager.Allocate()
	ue.Lock()
	ue.ENBGlobalID, ue.ENBS1APID = addr, 4500
	ue.Unlock()
	srv.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
	if raw, ok := waitMsg(ch, 200*time.Millisecond); !ok || decodeProcCode(raw) != pdu.ProcUEContextRelease {
		t.Fatal("no UE Context Release Command")
	}

	// Release Complete without the eNB UE S1AP ID still matches...
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 0))
	if raw, ok := waitMsg(ch, 60*time.Millisecond); ok {
		t.Fatalf("unexpected S1AP for the released connection: proc %d", decodeProcCode(raw))
	}
	// ...but only once.
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 4500))
	expectErrorIndication(t, ch)
}

func TestReleasedConnectionForgottenAfterTTL(t *testing.T) {
	srv := newTAUTestServer()
	srv.releasedS1TTL = 20 * time.Millisecond
	const addr = "10.10.70.6:36412"
	ch := setupSendCapture(srv, addr)
	srv.noteReleasedS1Connection(addr, 4600, 46)
	time.Sleep(80 * time.Millisecond)
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(4600, 46))
	expectErrorIndication(t, ch)
}

func TestReleaseCompleteAfterT3460AbortIsIgnored(t *testing.T) {
	srv, _, ue, ch := newAuthFailureFixtureWith(t, t3460TestDuration)
	for {
		proc, _, ok := nextS1AP(t, ch, 10*t3460TestDuration)
		if !ok {
			t.Fatal("no UE Context Release Command after T3460 abort")
		}
		if proc == pdu.ProcUEContextRelease {
			break
		}
	}
	srv.handleUEContextReleaseComplete(afAddr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 77))
	if raw, ok := waitMsg(ch, 60*time.Millisecond); ok {
		t.Fatalf("unexpected S1AP after Release Complete: proc %d", decodeProcCode(raw))
	}
}
