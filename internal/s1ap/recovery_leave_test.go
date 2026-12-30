package s1ap

import (
	"testing"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/models"
)

// A UE that has left the MME must not be restored from its record later.
func TestRecordOfUEThatLeftIsDetached(t *testing.T) {
	setup := func() (*Server, *recordingRecoveryStore) {
		srv, _, _ := buildOldMMEServer()
		srv.recoveryPersistent = true
		store := &recordingRecoveryStore{}
		srv.store = store
		return srv, store
	}
	detached := func(t *testing.T, store *recordingRecoveryStore) {
		t.Helper()
		waitFor(t, "record marked detached", func() bool { return store.lastState() == models.RecoveryStateDetached })
	}
	t.Run("transferred to another MME", func(t *testing.T) {
		srv, store := setup()
		srv.HandleContextAcknowledge(srv.ueManager.List()[0].MMEUES1APID, gtpv2.CauseRequestAccepted)
		detached(t, store)
	})
	t.Run("transfer denied", func(t *testing.T) {
		srv, store := setup()
		srv.HandleContextAcknowledge(srv.ueManager.List()[0].MMEUES1APID, gtpv2.CauseRequestDenied)
		if srv.ueManager.Count() != 1 || store.lastState() != "" {
			t.Errorf("UE count %d, record state %q", srv.ueManager.Count(), store.lastState())
		}
	})
	t.Run("cancelled by the HSS", func(t *testing.T) {
		srv, store := setup()
		srv.HandleNetworkDetach(srv.ueManager.List()[0])
		detached(t, store)
	})
}
