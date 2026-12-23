package s1ap

import (
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/nas/emm"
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
