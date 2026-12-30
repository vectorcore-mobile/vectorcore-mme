package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/plmn"
	s1apies "github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

const homeRealm = "epc.mnc435.mcc311.3gppnetwork.org"

func setHome311435(srv *Server) {
	srv.nfCfg.MCC, srv.nfCfg.MNC = "311", "435"
	srv.diameterOriginRealm = homeRealm
	srv.SetRoamingConfig(config.RoamingConfig{})
}

// purgeRecord is the record the MME itself writes for a UE on newCell.
func purgeRecord(t *testing.T, srv *Server, seen time.Time) *models.UERecoveryRecord {
	t.Helper()
	ue := uecontext.NewContext(1)
	ue.IMSI = "311435000070573"
	ue.KASME = make([]byte, 32)
	ue.GUTI = &emm.GUTI{PLMN: newNASPLMN, MMEGI: 1, MMEC: 1, MTMSI: 77}
	srv.applyS1APLocationToUELocked(ue, &newTAI, &newECGI)
	ue.LastReachabilityRefresh = seen
	rec, _ := srv.buildRecoveryRecordsLocked(ue, models.RecoveryStateDisconnected, "S1_RELEASED")
	return rec
}

func checkPurge(t *testing.T, s6a *purCaptureS6a, imsi string, age uint32) {
	t.Helper()
	s6a.expectPUR(t, imsi)
	loc := <-s6a.locs
	if loc.TAI == nil || *loc.TAI != wantNewTAI {
		t.Errorf("TAI = %+v, want %+v", loc.TAI, wantNewTAI)
	}
	if loc.ECGI == nil || (servingCell{loc.ECGI.PLMN, loc.ECGI.ECI}) != newCell {
		t.Errorf("ECGI = %+v, want %+v", loc.ECGI, newCell)
	}
	if loc.AgeMinutes == nil || *loc.AgeMinutes != age {
		t.Errorf("age = %v, want %d", loc.AgeMinutes, age)
	}
}

func TestRecoveryRecordPLMN(t *testing.T) {
	srv := newLoaderTestServer()
	rec := purgeRecord(t, srv, time.Now())
	if rec.TAIMCC != "311" || rec.TAIMNC != "435" || rec.GUTIMCC != "311" || rec.GUTIMNC != "435" {
		t.Errorf("TAI %s-%s, GUTI %s-%s, want 311-435", rec.TAIMCC, rec.TAIMNC, rec.GUTIMCC, rec.GUTIMNC)
	}
}

// A UE restored after a restart is purged at the HSS when it is detached.
func TestRecoveredUEIsPurged(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*models.UERecoveryRecord)
	}{
		{"record of this version", func(*models.UERecoveryRecord) {}},
		{"record with the old MNC digit order", func(r *models.UERecoveryRecord) { r.TAIMNC, r.GUTIMNC = "543", "543" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newLoaderTestServer()
			setHome311435(srv)
			s6a := newPURCaptureS6a()
			srv.s6a = s6a
			rec := purgeRecord(t, srv, time.Now().Add(-125*time.Minute-30*time.Second))
			overdue := time.Now().Add(-time.Minute)
			rec.ImplicitDetachDeadline = &overdue // the detach runs at once
			tc.edit(rec)
			srv.store = fakeRecoveryStore{ueRec: rec}
			ue, ok := srv.recoverUEFromStore(rec.CurrentGUTI)
			if !ok {
				t.Fatal("not recovered")
			}
			checkPurge(t, s6a, rec.IMSI, 125)
			req, ok := srv.routedS6aRequest(ue)
			if !ok || req.DestinationRealm != homeRealm || req.VisitedPLMN != (plmn.PLMN{MCC: "311", MNC: "435"}) {
				t.Errorf("route = %+v, %v", req, ok)
			}
		})
	}
}

func TestRecoveredUEWithoutLocationIsKept(t *testing.T) {
	srv := newLoaderTestServer()
	setHome311435(srv)
	rec := purgeRecord(t, srv, time.Now())
	reachable := time.Now().Add(time.Hour)
	rec.MobileReachableDeadline = &reachable
	rec.TAIMCC, rec.TAIMNC, rec.ECGI = "", "", "not an ECGI"
	srv.store = fakeRecoveryStore{ueRec: rec}
	ue, ok := srv.recoverUEFromStore(rec.CurrentGUTI)
	if !ok {
		t.Fatal("not recovered")
	}
	if _, ok := srv.routedS6aRequest(ue); ok {
		t.Error("HSS route without a serving PLMN")
	}
	srv.sendPURForUE(ue) // logs only
}

// The same holds for a UE imported from another MME.
func TestInterMMETAU_ImportedUEIsPurged(t *testing.T) {
	s6a := newPURCaptureS6a()
	srv := newS10TAUServer(newMockS10(), s6a, newCapturingS11())
	setHome311435(srv)
	ue := addTempUE(srv, "192.168.0.10:36412", 1010)
	ue.Lock()
	srv.applyS1APLocationToUELocked(ue, &newTAI, &newECGI)
	ue.SetECMState(emm.ECMConnected)
	ue.Unlock()
	resp := sampleContextResponse()
	resp.IMSI = "311435000070573"
	srv.importContextAndContinueTAU(ue, &s1apies.TAI{MCC: "311", MNC: "435", TAC: 7}, "10.0.0.2:2124", resp, srv.log)
	srv.sendPURForUE(ue)
	checkPurge(t, s6a, resp.IMSI, 0)
}

// The purge passes on the GUTI of the UE, which the HSS may ask to freeze.
func TestPurgePassesGUTI(t *testing.T) {
	srv := newLoaderTestServer()
	setHome311435(srv)
	s6a := newPURCaptureS6a()
	s6a.gutis = make(chan *emm.GUTI, 1)
	srv.s6a = s6a
	rec := purgeRecord(t, srv, time.Now())
	overdue := time.Now().Add(-time.Minute)
	rec.ImplicitDetachDeadline = &overdue
	srv.store = fakeRecoveryStore{ueRec: rec}
	if _, ok := srv.recoverUEFromStore(rec.CurrentGUTI); !ok {
		t.Fatal("not recovered")
	}
	s6a.expectPUR(t, rec.IMSI)
	if guti := <-s6a.gutis; guti == nil || uecontext.SerialiseGUTI(guti) != rec.CurrentGUTI {
		t.Errorf("GUTI = %+v, want %s", guti, rec.CurrentGUTI)
	}
}
