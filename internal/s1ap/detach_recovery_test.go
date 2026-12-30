package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
)

// A detach as the first message after an MME restart: the UE is only in the
// recovery record. Its session is deleted and it is purged at the HSS.
func TestInitialUEDetachRecoversUEFromStore(t *testing.T) {
	const addr = "10.10.91.1:36412"
	guti := &emm.GUTI{PLMN: newNASPLMN, MMEGI: 1, MMEC: 1, MTMSI: 77}
	setup := func(t *testing.T, edit func(*models.UERecoveryRecord)) (*Server, *dsrCaptureS11, *purCaptureS6a, *recordingRecoveryStore, chan []byte) {
		srv := newTAUTestServer()
		srv.recoveryPersistent = true
		setHome311435(srv)
		s11 := &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}
		s6a := newPURCaptureS6a()
		srv.s11, srv.s6a = s11, s6a
		rec := purgeRecord(t, srv, time.Now().Add(-time.Hour))
		reachable := time.Now().Add(time.Hour)
		rec.MobileReachableDeadline = &reachable
		rec.UplinkNASCount = 10
		if edit != nil {
			edit(rec)
		}
		store := &recordingRecoveryStore{fakeRecoveryStore: fakeRecoveryStore{ueRec: rec, sessions: []models.SessionRecoveryRecord{{
			IMSI: rec.IMSI, APN: "internet", DefaultEBI: 5, MMES11TEID: 0x1000, SGWS11TEID: 0x2000, SGWS11IP: "10.0.0.1:2123",
		}}}}
		srv.store = store
		return srv, s11, s6a, store, setupSendCapture(srv, addr)
	}
	const imsi = "311435000070573"

	for _, tc := range []struct {
		name   string
		typ    uint8
		accept bool
	}{
		{"switch off", emm.DetachTypeNormal | 0x08, false},
		{"normal", emm.DetachTypeNormal, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, s11, s6a, store, ch := setup(t, nil)
			srv.handleInitialUEDetach(newTempUEOnNewCell(srv, addr), 1, 77, nil, true, &newTAI, buildProtectedDetachPDU(t, guti, tc.typ, 11))
			checkPurge(t, s6a, imsi, 0)
			if dsrs := s11.deleteSessions(); len(dsrs) != 1 || dsrs[0].SGWC_TEID != 0x2000 {
				t.Fatalf("DSRs %+v, want one for the stored session", dsrs)
			}
			first, ok := waitMsg(ch, time.Second)
			if !ok {
				t.Fatal("nothing sent to the eNB")
			}
			if accept := decodeProcCode(first) == 11; accept != tc.accept { // Downlink NAS Transport
				t.Errorf("Detach Accept sent = %v, want %v", accept, tc.accept)
			}
			ue, ok := srv.ueManager.GetByIMSI(imsi)
			if !ok {
				t.Fatal("context gone before the release")
			}
			srv.HandleDSRResult(ue.MMEUES1APID, 5, nil)
			srv.handleMessage(addr, buildUEContextReleaseComplete(ue.MMEUES1APID, 900))
			waitFor(t, "context removed", func() bool { return srv.ueManager.Count() == 0 })
			waitFor(t, "record marked detached", func() bool { return store.lastState() == models.RecoveryStateDetached })
		})
	}

	t.Run("bad MAC", func(t *testing.T) {
		srv, s11, s6a, _, _ := setup(t, func(r *models.UERecoveryRecord) { r.NASIntegrityAlg = 1 })
		srv.handleInitialUEDetach(newTempUEOnNewCell(srv, addr), 1, 77, nil, true, &newTAI, buildProtectedDetachPDU(t, guti, emm.DetachTypeNormal, 11))
		if n := len(s11.deleteSessions()); n != 0 || len(s6a.purs) != 0 {
			t.Fatalf("%d DSRs and %d PURs for a detach that is not verified", n, len(s6a.purs))
		}
		ue, ok := srv.ueManager.GetByIMSI(imsi)
		if !ok || emmState(ue) != emm.StateRegistered {
			t.Fatal("UE no longer registered")
		}
	})

	t.Run("implicit detach overdue", func(t *testing.T) {
		srv, s11, s6a, _, _ := setup(t, func(r *models.UERecoveryRecord) {
			past := time.Now().Add(-time.Minute)
			r.ImplicitDetachDeadline = &past
		})
		srv.handleInitialUEDetach(newTempUEOnNewCell(srv, addr), 1, 77, nil, true, &newTAI, buildProtectedDetachPDU(t, guti, emm.DetachTypeNormal|0x08, 11))
		s6a.expectPUR(t, imsi)
		waitFor(t, "session deleted", func() bool { return len(s11.deleteSessions()) >= 1 })
		time.Sleep(50 * time.Millisecond)
		if n := len(s11.deleteSessions()); n != 1 || len(s6a.purs) != 0 {
			t.Fatalf("%d DSRs and %d more PURs, want one of each", n, len(s6a.purs))
		}
	})

	t.Run("unknown", func(t *testing.T) {
		srv, s11, s6a, _, _ := setup(t, nil)
		srv.handleInitialUEDetach(newTempUEOnNewCell(srv, addr), 1, 78, nil, true, &newTAI, buildProtectedDetachPDU(t, guti, emm.DetachTypeNormal, 11))
		if srv.ueManager.Count() != 0 || len(s11.deleteSessions()) != 0 || len(s6a.purs) != 0 {
			t.Fatal("something done for an unknown UE")
		}
	})
}
