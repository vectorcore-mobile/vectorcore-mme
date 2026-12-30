package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// A UE whose resume fails is idle again: its mobile reachable timer must run,
// or it would never be detached if it does not return.
func TestFailedResumeStartsMobileReachableTimer(t *testing.T) {
	const addr = "10.0.0.1:36412"
	for name, fail := range map[string]func(*Server, uint32){
		"Initial Context Setup Failure": func(s *Server, mmeID uint32) {
			s.handleInitialContextSetupFailure(addr, nil, []pdu.ProtocolIE{{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)}})
		},
		"Error Indication": func(s *Server, mmeID uint32) { s.rollbackResumeICSOnErrorIndication(addr, mmeID, 7) },
	} {
		for step, state := range map[uint8]emm.EMMState{
			uecontext.AttachStepWaitingICSRespSR:  emm.StateRegistered,
			uecontext.AttachStepWaitingICSRespTAU: emm.StateTrackingAreaUpdating,
		} {
			t.Run(name+" "+state.String(), func(t *testing.T) {
				srv := newTestServer(&mockS11{})
				srv.nasCfg.Timers.T3412 = 3600
				ue := allocateTestUE(srv, addr, 0x1111, true)
				ue.Lock()
				ue.ENBS1APID, ue.AttachStep = 7, step
				ue.SetEMMState(state)
				ue.Unlock()
				fail(srv, ue.MMEUES1APID)
				ue.Lock()
				defer ue.Unlock()
				if ue.ECMState != emm.ECMIdle || !ue.MobileReachableTimerActive || time.Until(ue.MobileReachableDeadline) < 59*time.Minute {
					t.Errorf("%s, timer running %v until %v", ue.ECMState, ue.MobileReachableTimerActive, ue.MobileReachableDeadline)
				}
				ue.StopAllTimers()
			})
		}
	}
}
