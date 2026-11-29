package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// claimByImplicitDetach puts ue in the state onImplicitDetachExpiry leaves it
// in: terminal cleanup claimed, EMM-DEREGISTERED-INITIATED.
func claimByImplicitDetach(ue *uecontext.Context) {
	ue.Lock()
	ue.ImplicitDetachCleanupStarted = true
	ue.ReachabilityState = "terminal-cleanup"
	ue.SetEMMState(emm.StateDeregisteredInitiated)
	ue.Unlock()
}

func TestIdleTAUForUEClaimedByImplicitDetachIsRejected(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "10.10.90.1:36412"
	ch := setupSendCapture(srv, addr)
	ue, guti := makeRegisteredUEWithNullKeys(srv, addr)
	ue.Lock()
	ue.ENBGlobalID, ue.ENBS1APID = "", 0 // idle
	ue.Unlock()
	claimByImplicitDetach(ue)

	temp := newTempUE(srv, addr, 900)
	srv.handleIdleTAUMessage(temp, nil, buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, guti))

	proc, nasPDU, ok := nextS1AP(t, ch, 300*time.Millisecond)
	if !ok || proc != pdu.ProcDownlinkNASTransport || nasPDU[1] != emm.MsgTrackingAreaUpdateReject || nasPDU[2] != emm.CauseImplicitlyDetached {
		t.Fatalf("got proc %d NAS %x (ok=%v), want TAU Reject #10", proc, nasPDU, ok)
	}
	if proc, _, ok := nextS1AP(t, ch, 300*time.Millisecond); !ok || proc != pdu.ProcUEContextRelease {
		t.Fatalf("got proc %d (ok=%v), want UE Context Release Command", proc, ok)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.ENBGlobalID != "" || ue.EMMState != emm.StateDeregisteredInitiated {
		t.Fatalf("claimed UE revived: enb=%q emm=%s", ue.ENBGlobalID, ue.EMMState)
	}
	if !ueRemoved(srv, temp) {
		t.Fatal("temporary context kept")
	}
}

func TestServiceRequestForUEClaimedAtCommitIsRejected(t *testing.T) {
	srv := newTAUTestServer()
	const addr = "10.10.90.2:36412"
	ch := setupSendCapture(srv, addr)
	realUE, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	// Claimed after the initial EMM-state snapshot but before the binding is
	// moved: only the commit-time check sees it.
	realUE.Lock()
	realUE.ImplicitDetachCleanupStarted = true
	realUE.Unlock()

	temp := newTempUE(srv, addr, 901)
	srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	expectRejectThenRelease(t, ch, emm.MsgServiceReject, temp.MMEUES1APID, 901, ies.CauseNASNormalRelease)
	realUE.Lock()
	defer realUE.Unlock()
	if realUE.ENBS1APID == 901 || realUE.AttachStep == uecontext.AttachStepWaitingICSRespSR {
		t.Fatalf("claimed UE rebound: enb_ue_id=%d attach_step=%d", realUE.ENBS1APID, realUE.AttachStep)
	}
}

// TestIdleTAURacingImplicitDetachNeverAcceptsAVanishingContext replays the
// original flake: a store-only UE without a reachability deadline goes
// straight into implicit detach (zero timers) while its TAU is processed.
// Either outcome is fine, but a TAU Accept must leave a live context.
func TestIdleTAURacingImplicitDetachNeverAcceptsAVanishingContext(t *testing.T) {
	for i := 0; i < 25; i++ {
		srv := newTAUTestServer()
		srv.recoveryPersistent = true
		const addr = "10.10.90.3:36412"
		ch := setupSendCapture(srv, addr)
		guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0x2468}
		rec := testGUTIRecord("001010000000088", uecontext.SerialiseGUTI(guti), models.RecoveryStateDisconnected)
		rec.MobileReachableDeadline = nil // stale record: implicit detach starts at once
		srv.store = fakeRecoveryStore{ueRec: rec}

		srv.handleIdleTAUMessage(newTempUE(srv, addr, 4000), nil, buildPlainTAUNASPDU(emm.EPSUpdateTypePeriodic, guti))

		_, nasPDU, ok := nextS1AP(t, ch, 300*time.Millisecond)
		if !ok || len(nasPDU) < 2 {
			t.Fatalf("iteration %d: no NAS answer to the TAU", i)
		}
		// A reject goes out plain; the TAU Accept is protected (and here
		// ciphered), so a protected answer is the Accept.
		if nasPDU[0]>>4 == 0 {
			if nasPDU[1] != emm.MsgTrackingAreaUpdateReject || nasPDU[2] != emm.CauseImplicitlyDetached {
				t.Fatalf("iteration %d: plain NAS %x, want TAU Reject #10", i, nasPDU)
			}
			continue
		}
		time.Sleep(20 * time.Millisecond) // let any stray cleanup run
		if _, ok := srv.ueManager.GetByIMSI(rec.IMSI); !ok {
			t.Fatalf("iteration %d: TAU accepted but the context was removed", i)
		}
	}
}
