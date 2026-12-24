package s1ap

import (
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// nextProcedure returns the procedure code of the next PDU sent, or false
// when nothing is sent within the time given.
func nextProcedure(t *testing.T, ch chan []byte, within time.Duration) (uint8, bool) {
	t.Helper()
	select {
	case raw := <-ch:
		msg, err := pdu.Decode(raw)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		return msg.ProcedureCode, true
	case <-time.After(within):
		return 0, false
	}
}

// reconnected is a UE, connected on eNB UE ID 120, that sends a (Extended)
// Service Request on a new connection, ID 121, to the same eNB.
func reconnected(t *testing.T, extended bool) (*Server, *uecontext.Context, chan []byte) {
	t.Helper()
	srv := newTAUTestServer()
	const addr = "10.0.3.10:36412"
	ch := setupSendCapture(srv, addr)
	ue, mmec, mtmsi := makeRegisteredIdleUE(srv, addr)
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.ENBS1APID = 120
	ue.S1BindingGeneration = 4
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID = 121
	temp.ENBGlobalID = addr
	temp.Unlock()
	if extended {
		srv.resumeIdleUEFromInitialUE(temp, ue, nil, zap.NewNop())
	} else {
		srv.handleServiceRequest(temp, mmec, mtmsi, nil, true, nil, buildSRPDU(1))
	}
	if code, ok := nextProcedure(t, ch, 100*time.Millisecond); !ok || code != pdu.ProcUEContextRelease {
		t.Fatalf("first message: procedure %d (sent %v), want the release of the old connection", code, ok)
	}
	return srv, ue, ch
}

// TS 36.413 10.6: the new connection has the MME UE S1AP ID of the old one, so
// the eNB must have released that before the Initial Context Setup arrives.
func TestResumeWaitsForReleaseOfOldConnection(t *testing.T) {
	for name, extended := range map[string]bool{"Service Request": false, "Extended Service Request": true} {
		t.Run(name, func(t *testing.T) {
			srv, ue, ch := reconnected(t, extended)
			if code, ok := nextProcedure(t, ch, 150*time.Millisecond); ok {
				t.Fatalf("procedure %d sent before the old connection's Release Complete", code)
			}
			srv.handleUEContextReleaseComplete("10.0.3.10:36412", &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 120))
			if code, ok := nextProcedure(t, ch, 200*time.Millisecond); !ok || code != pdu.ProcInitialContextSetup {
				t.Fatalf("after Release Complete: procedure %d (sent %v), want InitialContextSetup", code, ok)
			}
			if code, ok := nextProcedure(t, ch, 600*time.Millisecond); ok {
				t.Fatalf("procedure %d sent as well", code)
			}
			ue.Lock()
			defer ue.Unlock()
			if ue.ENBS1APID != 121 || ue.AttachStep != uecontext.AttachStepWaitingICSRespSR || len(ue.ObsoleteS1Releases) != 0 {
				t.Errorf("binding %d, step %d, %d old releases", ue.ENBS1APID, ue.AttachStep, len(ue.ObsoleteS1Releases))
			}
		})
	}
}

// An eNB that never answers the release does not keep the UE out.
func TestResumeProceedsWithoutReleaseComplete(t *testing.T) {
	_, _, ch := reconnected(t, false)
	if code, ok := nextProcedure(t, ch, serviceRequestReleaseWaitTimeout+300*time.Millisecond); !ok || code != pdu.ProcInitialContextSetup {
		t.Fatalf("procedure %d (sent %v), want InitialContextSetup after the wait", code, ok)
	}
}

// A second reconnect during the wait: one Initial Context Setup, for the
// connection that is current, after both old ones are released.
func TestSecondReconnectDuringReleaseWait(t *testing.T) {
	srv, ue, ch := reconnected(t, true)
	const addr = "10.0.3.10:36412"
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID = 122
	temp.ENBGlobalID = addr
	temp.Unlock()
	srv.resumeIdleUEFromInitialUE(temp, ue, nil, zap.NewNop())
	if code, ok := nextProcedure(t, ch, 100*time.Millisecond); !ok || code != pdu.ProcUEContextRelease {
		t.Fatalf("procedure %d (sent %v), want the release of connection 121", code, ok)
	}
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 120))
	if code, ok := nextProcedure(t, ch, 100*time.Millisecond); ok {
		t.Fatalf("procedure %d sent while connection 121 is not released", code)
	}
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 121))
	if code, ok := nextProcedure(t, ch, 200*time.Millisecond); !ok || code != pdu.ProcInitialContextSetup {
		t.Fatalf("procedure %d (sent %v), want InitialContextSetup", code, ok)
	}
	if code, ok := nextProcedure(t, ch, 600*time.Millisecond); ok {
		t.Fatalf("procedure %d sent as well", code)
	}
}

func unknownPair(mmeUEID, enbUEID uint32) []pdu.ProtocolIE {
	return append(releaseCompleteIDs(mmeUEID, enbUEID), pdu.ProtocolIE{
		ID: pdu.IECause, Value: ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownPairUES1APID)})
}

// TS 36.413 10.6: an eNB that does not know the old connection answers the
// release with an Error Indication. That ends the wait, not the new connection.
func TestErrorIndicationForOldConnectionEndsReleaseWait(t *testing.T) {
	srv, ue, ch := reconnected(t, false)
	srv.handleErrorIndication("10.0.3.10:36412", nil, unknownPair(ue.MMEUES1APID, 120))
	if code, ok := nextProcedure(t, ch, 200*time.Millisecond); !ok || code != pdu.ProcInitialContextSetup {
		t.Fatalf("procedure %d (sent %v), want InitialContextSetup", code, ok)
	}
	ue.Lock()
	bound, step := ue.ENBS1APID, ue.AttachStep
	ue.Unlock()
	if bound != 121 || step != uecontext.AttachStepWaitingICSRespSR {
		t.Errorf("binding %d, step %d", bound, step)
	}
	// One for the new connection still ends the resume.
	srv.handleErrorIndication("10.0.3.10:36412", nil, unknownPair(ue.MMEUES1APID, 121))
	ue.Lock()
	defer ue.Unlock()
	if ue.AttachStep != uecontext.AttachStepNone || ue.ECMState != emm.ECMIdle {
		t.Errorf("after the error for connection 121: step %d, %v", ue.AttachStep, ue.ECMState)
	}
}

// After a failed resume the UE has no binding, but the eNB is still releasing
// the first connection: the next Service Request waits for that as well.
func TestResumeAfterFailureWaitsForEarlierRelease(t *testing.T) {
	srv, ue, ch := reconnected(t, false)
	const addr = "10.0.3.10:36412"
	srv.handleErrorIndication(addr, nil, unknownPair(ue.MMEUES1APID, 121))
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID = 122
	temp.ENBGlobalID = addr
	temp.Unlock()
	srv.resumeIdleUEFromInitialUE(temp, ue, nil, zap.NewNop())
	if code, ok := nextProcedure(t, ch, 150*time.Millisecond); ok {
		t.Fatalf("procedure %d sent before connection 120 is released", code)
	}
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 120))
	if code, ok := nextProcedure(t, ch, 200*time.Millisecond); !ok || code != pdu.ProcInitialContextSetup {
		t.Fatalf("procedure %d (sent %v), want InitialContextSetup", code, ok)
	}
}

// tauReconnected is a UE, connected on eNB UE ID 120, whose TAU Request comes
// on a new connection, ID 121, from the eNB given.
func tauReconnected(t *testing.T, active bool, newAddr string) (*Server, *uecontext.Context, *emm.GUTI, chan []byte) {
	t.Helper()
	srv := newTAUTestServer()
	const addr = "10.0.3.11:36412"
	ch := setupSendCapture(srv, addr)
	newCh := ch
	if newAddr != addr {
		newCh = setupSendCapture(srv, newAddr)
	}
	ue, _, _ := makeRegisteredIdleUE(srv, addr)
	guti := &emm.GUTI{PLMN: [3]byte{0x00, 0xF1, 0x10}, MMEGI: 1, MMEC: 1, MTMSI: 0xAABBCCDD}
	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.ENBS1APID = 120
	ue.ENBGlobalID = addr
	ue.S1BindingGeneration = 4
	ue.Unlock()
	srv.ueManager.UpdateGUTI(ue, guti)
	sendTAU(srv, guti, active, newAddr, 121)
	if code, ok := nextProcedure(t, ch, 100*time.Millisecond); !ok || code != pdu.ProcUEContextRelease {
		t.Fatalf("first message: procedure %d (sent %v), want the release of the old connection", code, ok)
	}
	return srv, ue, guti, newCh
}

func sendTAU(srv *Server, guti *emm.GUTI, active bool, addr string, enbUEID uint32) {
	temp := srv.ueManager.Allocate()
	temp.Lock()
	temp.ENBS1APID = enbUEID
	temp.ENBGlobalID = addr
	temp.Unlock()
	srv.handleIdleTAUMessage(temp, nil, buildPlainTAUNASPDUWithActiveFlag(emm.EPSUpdateTypePeriodic, active, guti))
}

// TS 36.413 10.6: the same for the TAU Accept, alone or in the Initial Context
// Setup (active flag).
func TestTAUAcceptWaitsForReleaseOfOldConnection(t *testing.T) {
	const addr = "10.0.3.11:36412"
	for name, active := range map[string]bool{"no active flag": false, "active flag": true} {
		t.Run(name, func(t *testing.T) {
			want := uint8(pdu.ProcDownlinkNASTransport)
			if active {
				want = pdu.ProcInitialContextSetup
			}
			srv, ue, _, ch := tauReconnected(t, active, addr)
			if code, ok := nextProcedure(t, ch, 150*time.Millisecond); ok {
				t.Fatalf("procedure %d sent before the old connection's Release Complete", code)
			}
			srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 120))
			if code, ok := nextProcedure(t, ch, 200*time.Millisecond); !ok || code != want {
				t.Fatalf("after Release Complete: procedure %d (sent %v), want %d", code, ok, want)
			}
			if active {
				return
			}
			// The connection has served its purpose and is released.
			if code, ok := nextProcedure(t, ch, 200*time.Millisecond); !ok || code != pdu.ProcUEContextRelease {
				t.Fatalf("after TAU Accept: procedure %d (sent %v), want the release", code, ok)
			}
		})
	}
}

// S1AP IDs are per S1 interface: another eNB has nothing to release first.
func TestTAUAcceptOnOtherENBDoesNotWait(t *testing.T) {
	_, _, _, ch := tauReconnected(t, false, "10.0.3.12:36412")
	if code, ok := nextProcedure(t, ch, 100*time.Millisecond); !ok || code != pdu.ProcDownlinkNASTransport {
		t.Fatalf("procedure %d (sent %v), want the TAU Accept", code, ok)
	}
}

// A second TAU Request during the wait: one TAU Accept, on the newer connection.
func TestSecondTAUDuringReleaseWait(t *testing.T) {
	const addr = "10.0.3.11:36412"
	srv, ue, guti, ch := tauReconnected(t, false, addr)
	sendTAU(srv, guti, false, addr, 122)
	if code, ok := nextProcedure(t, ch, 100*time.Millisecond); !ok || code != pdu.ProcUEContextRelease {
		t.Fatalf("procedure %d (sent %v), want the release of connection 121", code, ok)
	}
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 120))
	if code, ok := nextProcedure(t, ch, 100*time.Millisecond); ok {
		t.Fatalf("procedure %d sent while connection 121 is not released", code)
	}
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 121))
	for _, want := range []uint8{pdu.ProcDownlinkNASTransport, pdu.ProcUEContextRelease} {
		if code, ok := nextProcedure(t, ch, 200*time.Millisecond); !ok || code != want {
			t.Fatalf("procedure %d (sent %v), want %d", code, ok, want)
		}
	}
	if code, ok := nextProcedure(t, ch, 200*time.Millisecond); ok {
		t.Fatalf("procedure %d sent as well", code)
	}
}

// The new connection is lost during the wait: nothing is sent, and the UE stays
// registered.
func TestTAUConnectionLostDuringReleaseWait(t *testing.T) {
	const addr = "10.0.3.11:36412"
	srv, ue, _, ch := tauReconnected(t, false, addr)
	ue.Lock()
	ue.SetECMState(emm.ECMIdle)
	ue.Unlock()
	srv.handleUEContextReleaseComplete(addr, &pdu.PDU{}, releaseCompleteIDs(ue.MMEUES1APID, 120))
	if code, ok := nextProcedure(t, ch, 150*time.Millisecond); ok {
		t.Fatalf("procedure %d sent on a lost connection", code)
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.EMMState != emm.StateRegistered {
		t.Errorf("EMM state %v, want registered", ue.EMMState)
	}
}
