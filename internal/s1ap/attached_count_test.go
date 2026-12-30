package s1ap

import (
	"context"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
	"go.uber.org/zap"
)

// Every UE is added to the attached count once and, whichever way it leaves,
// subtracted once.
func TestAttachedCount(t *testing.T) {
	const addr = "10.0.0.1:36412"
	for name, leave := range map[string]func(*Server, *uecontext.Context){
		"detach": func(s *Server, ue *uecontext.Context) {
			ue.Lock()
			ue.SetEMMState(emm.StateDeregisteredInitiated)
			id := ue.MMEUES1APID
			ue.Unlock()
			s.cleanupDetachedUE(id, "test")
			s.cleanupDetachedUE(id, "test")
		},
		"shutdown": func(s *Server, _ *uecontext.Context) { s.Shutdown(context.Background()) },
		"transferred over S10": func(s *Server, ue *uecontext.Context) {
			s.HandleContextAcknowledge(ue.MMEUES1APID, gtpv2.CauseRequestAccepted)
		},
		"LTE-M restricted": func(s *Server, ue *uecontext.Context) {
			ue.Lock()
			ue.AccessRestrictionData = 1 << 11 // LTE-M not allowed
			ue.LTEMIndicated = true
			ue.Unlock()
			s.enforceLTEMAccessRestriction(ue)
		},
		"attaches again without a detach": func(s *Server, ue *uecontext.Context) {
			again := s.ueManager.Allocate()
			again.IMSI = ue.IMSI
			s.confirmAuthenticatedIdentityOwnership(again, zap.NewNop())
			if _, ok := s.ueManager.GetByMMEID(ue.MMEUES1APID); ok {
				t.Error("old context kept")
			}
			s.ueManager.Remove(again)
		},
	} {
		t.Run(name, func(t *testing.T) {
			before := gaugeValue(metrics.AttachedUEs)
			srv := newTestServer(&mockS11{})
			ue := allocateTestUE(srv, addr, 0x1111, true)
			srv.ueManager.Register(ue)
			srv.ueManager.CountAttached(ue)
			srv.ueManager.CountAttached(ue) // attach on the same context
			if n := gaugeValue(metrics.AttachedUEs) - before; n != 1 {
				t.Errorf("attached: %v, want 1", n)
			}
			leave(srv, ue)
			if n := gaugeValue(metrics.AttachedUEs) - before; n != 0 {
				t.Errorf("after leaving: %v, want 0", n)
			}
		})
	}
	t.Run("restored after a restart", func(t *testing.T) {
		before := gaugeValue(metrics.AttachedUEs)
		srv, _, s6a, _ := restartedServer(t, idleRecord(t, time.Now().Add(-2*time.Hour)))
		if n := gaugeValue(metrics.AttachedUEs) - before; n != 1 {
			t.Errorf("restored: %v, want 1", n)
		}
		waitFor(t, "implicit detach", func() bool { return len(s6a.purs) == 1 })
		waitFor(t, "count back to 0", func() bool { return srv.ueManager.Count() == 0 && gaugeValue(metrics.AttachedUEs) == before })
	})
}
