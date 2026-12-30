package s1ap

import (
	"context"
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
)

// When a UE goes idle its mobile reachable timer runs, and the record written has
// the deadline of this idle period, not none and not that of an earlier one.
func TestIdleRecordHasCurrentDeadline(t *testing.T) {
	const addr = "10.0.0.1:36412"
	for name, goIdle := range map[string]func(*Server, uint32){
		"release complete": func(s *Server, mmeID uint32) {
			s.handleUEContextReleaseComplete(addr, nil, []pdu.ProtocolIE{
				{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
				{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(7)},
			})
		},
		"eNB disconnect": func(s *Server, _ uint32) { s.handleDisconnect(addr) },
		"eNB reset":      func(s *Server, _ uint32) { s.handleENBReset(addr) },
		"eNB partial reset": func(s *Server, mmeID uint32) {
			s.handlePartialENBReset(addr, []resetConnectionItem{{HasMMEUEID: true, MMEUEID: mmeID, HasENBUEID: true, ENBUEID: 7}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newTestServer(&mockS11{})
			srv.nasCfg.Timers.T3412 = 3600
			srv.recoveryPersistent = true
			recs := make(chan *models.UERecoveryRecord, 8)
			srv.store = recordChanStore{recs: recs}
			registerTestENB(srv, addr)
			ue := allocateTestUE(srv, addr, 0x1111, true)
			ue.Lock()
			ue.ENBS1APID = 7
			ue.ECMState = emm.ECMConnected
			ue.MobileReachableDeadline = time.Now().Add(-time.Hour) // earlier idle period
			mmeID := ue.MMEUES1APID
			ue.Unlock()

			if rec, _ := srv.buildRecoveryRecordsLocked(ue, models.RecoveryStateRecovered, "ESTABLISHED"); rec.MobileReachableDeadline != nil {
				t.Errorf("record of a connected UE has deadline %v", rec.MobileReachableDeadline)
			}
			goIdle(srv, mmeID)
			select {
			case rec := <-recs:
				if rec.MobileReachableDeadline == nil || time.Until(*rec.MobileReachableDeadline) < 59*time.Minute {
					t.Errorf("deadline = %v, want in 60 minutes", rec.MobileReachableDeadline)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("no record written")
			}
			ue.Lock()
			defer ue.Unlock()
			if !ue.MobileReachableTimerActive {
				t.Error("mobile reachable timer not running")
			}
		})
	}
}

// recordChanStore passes on the UE records written.
type recordChanStore struct {
	noopStore
	recs chan *models.UERecoveryRecord
}

func (s recordChanStore) UpsertUERecoveryRecord(_ context.Context, rec *models.UERecoveryRecord) error {
	s.recs <- rec
	return nil
}

// A partial Reset during the attach writes no record: the UE is not registered.
func TestPartialResetDuringAttachWritesNoRecord(t *testing.T) {
	const addr = "10.0.0.1:36412"
	srv := newTestServer(&mockS11{})
	srv.recoveryPersistent = true
	recs := make(chan *models.UERecoveryRecord, 8)
	srv.store = recordChanStore{recs: recs}
	ue := allocateTestUE(srv, addr, 0, false)
	srv.handlePartialENBReset(addr, []resetConnectionItem{{HasMMEUEID: true, MMEUEID: ue.MMEUES1APID}})
	select {
	case rec := <-recs:
		t.Errorf("record written: %+v", rec)
	case <-time.After(100 * time.Millisecond):
	}
}
