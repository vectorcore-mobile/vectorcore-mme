package s1ap

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	sqlitestore "github.com/vectorcore/mme/internal/repository/sqlite"
	"github.com/vectorcore/mme/internal/uecontext"
)

const restartIMSI = "311435000070573"

func openRecoveryStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "mme.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(models.AllModels()...); err != nil {
		t.Fatal(err)
	}
	conn, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return sqlitestore.New(db)
}

// restartedServer returns a server that has started again with the UEs of recs
// in its database: T3412 and guard 60 min, implicit detach 1 s.
func restartedServer(t *testing.T, recs ...*models.UERecoveryRecord) (*Server, *dsrCaptureS11, *purCaptureS6a, *sqlitestore.Store) {
	t.Helper()
	store, ctx := openRecoveryStore(t), context.Background()
	for i, rec := range recs {
		rec.RestartEpoch = "before"
		if err := store.UpsertUERecoveryRecord(ctx, rec); err != nil {
			t.Fatal(err)
		}
		if err := store.UpsertSessionRecoveryRecord(ctx, &models.SessionRecoveryRecord{
			IMSI: rec.IMSI, APN: "internet", DefaultEBI: 5, MMES11TEID: 0x1000 + uint32(i), SGWS11TEID: 0x2000 + uint32(i),
			SGWS11IP: "10.0.0.1:2123", RestartEpoch: "before", RecoveryState: rec.RecoveryState,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.MarkRecoveryRecordsStaleAfterRestart(ctx, "after"); err != nil {
		t.Fatal(err)
	}
	s11, s6a := &dsrCaptureS11{mbrMockS11: newMBRMock(nil)}, newPURCaptureS6a()
	srv := newTestServer(s11)
	setHome311435(srv)
	srv.s6a, srv.store, srv.recoveryPersistent, srv.restartEpoch = s6a, store, true, "after"
	srv.nasCfg.Timers.T3412 = 3600
	srv.emmTimersCfg = config.EMMTimersConfig{ImplicitDetachSeconds: 1, ImplicitDetachCleanupTimeoutSeconds: 1}
	srv.RestoreUEsAfterRestart()
	t.Cleanup(func() {
		for _, ue := range srv.ueManager.List() {
			srv.ueManager.Remove(ue)
		}
	})
	return srv, s11, s6a, store
}

// idleRecord is the record of a UE that became idle at seen.
func idleRecord(t *testing.T, seen time.Time) *models.UERecoveryRecord {
	rec := purgeRecord(t, newLoaderTestServer(), seen)
	deadline := seen.Add(time.Hour)
	rec.LastSeenAt, rec.MobileReachableDeadline = &seen, &deadline
	return rec
}

func restoredUE(t *testing.T, srv *Server, imsi string) *uecontext.Context {
	t.Helper()
	ue, ok := srv.ueManager.GetByIMSI(imsi)
	if !ok {
		t.Fatalf("%s not restored", imsi)
	}
	return ue
}

func near(got, want time.Time) bool { return got.Sub(want).Abs() < 5*time.Second }

// The UE never comes back: it is detached, purged and its session deleted.
func TestRestart_OverdueUEIsPurged(t *testing.T) {
	srv, s11, s6a, store := restartedServer(t, idleRecord(t, time.Now().Add(-2*time.Hour)))
	restoredUE(t, srv, restartIMSI)
	s6a.expectNoPUR(t) // it still has the implicit detach time to return
	waitFor(t, "implicit detach", func() bool { return len(s6a.purs) == 1 })
	checkPurge(t, s6a, restartIMSI, 120)
	waitFor(t, "Delete Session", func() bool { return len(s11.deleteSessions()) == 1 })
	if dsr := s11.deleteSessions()[0]; dsr.SGWC_TEID != 0x2000 {
		t.Errorf("DSR for TEID %#x, want 0x2000", dsr.SGWC_TEID)
	}
	waitFor(t, "record marked detached", func() bool {
		rec, err := store.GetUERecoveryByIMSI(context.Background(), restartIMSI)
		return err == nil && rec.RecoveryState == models.RecoveryStateDetached
	})
	if n := srv.ueManager.Count(); n != 0 {
		t.Errorf("%d UE contexts left", n)
	}
}

func TestRestart_ReturningUEIsNotPurged(t *testing.T) {
	srv, s11, s6a, _ := restartedServer(t, idleRecord(t, time.Now().Add(-2*time.Hour)))
	ue := restoredUE(t, srv, restartIMSI)
	srv.refreshReachability(ue, "tau")
	time.Sleep(1300 * time.Millisecond)
	s6a.expectNoPUR(t)
	if len(s11.deleteSessions()) != 0 || srv.ueManager.Count() != 1 {
		t.Error("UE detached although it returned")
	}
}

func TestRestart_Deadlines(t *testing.T) {
	now := time.Now().UTC()
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	for _, tc := range []struct {
		name             string
		edit             func(*models.UERecoveryRecord)
		mobile, implicit time.Duration // from now; 0: not running
		teid             uint32
	}{
		{"idle", func(*models.UERecoveryRecord) {}, 50 * time.Minute, 0, 0x2000},
		{"idle, no deadline in the record", func(r *models.UERecoveryRecord) { r.MobileReachableDeadline = nil }, 50 * time.Minute, 0, 0x2000},
		{"idle, deadline of an earlier idle period", func(r *models.UERecoveryRecord) { r.MobileReachableDeadline = at(-time.Hour) }, 50 * time.Minute, 0, 0x2000},
		{"connected for days", func(r *models.UERecoveryRecord) {
			r.LastECMState, r.LastSeenAt, r.MobileReachableDeadline = emm.ECMConnected.String(), at(-72*time.Hour), nil
		}, time.Hour, 0, 0x2000},
		{"overdue", func(r *models.UERecoveryRecord) {
			r.LastSeenAt, r.MobileReachableDeadline = at(-23*time.Hour), at(-22*time.Hour)
		}, 0, time.Second, 0x2000},
		{"overdue, session too old", func(r *models.UERecoveryRecord) {
			r.LastSeenAt, r.MobileReachableDeadline = at(-25*time.Hour), at(-24*time.Hour)
		}, 0, time.Second, 0},
		{"implicit detach pending", func(r *models.UERecoveryRecord) { r.ImplicitDetachDeadline = at(time.Minute) }, 0, time.Minute, 0x2000},
		{"detach interrupted", func(r *models.UERecoveryRecord) { r.TerminalCleanupActive = true }, 0, time.Second, 0x2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := idleRecord(t, now.Add(-10*time.Minute))
			tc.edit(rec)
			srv, _, _, _ := restartedServer(t, rec)
			ue := restoredUE(t, srv, restartIMSI)
			ue.Lock()
			defer ue.Unlock()
			if ue.MobileReachableTimerActive != (tc.mobile != 0) || ue.ImplicitDetachTimerActive != (tc.implicit != 0) {
				t.Fatalf("timers: mobile %v, implicit %v", ue.MobileReachableTimerActive, ue.ImplicitDetachTimerActive)
			}
			if tc.mobile != 0 && !near(ue.MobileReachableDeadline, now.Add(tc.mobile)) {
				t.Errorf("mobile reachable deadline in %v, want %v", ue.MobileReachableDeadline.Sub(now), tc.mobile)
			}
			if tc.implicit != 0 && !near(ue.ImplicitDetachDeadline, now.Add(tc.implicit)) {
				t.Errorf("implicit detach deadline in %v, want %v", ue.ImplicitDetachDeadline.Sub(now), tc.implicit)
			}
			if ue.SGWC_TEID != tc.teid {
				t.Errorf("S-GW TEID %#x, want %#x", ue.SGWC_TEID, tc.teid)
			}
		})
	}
}

// Detaches that the restart makes due together are spread, and only those move.
func TestRestart_DetachesAreSpread(t *testing.T) {
	const n = 100
	var recs []*models.UERecoveryRecord
	add := func(imsi string, seen time.Time) {
		rec := idleRecord(t, seen)
		guti, err := uecontext.DeserialiseGUTI(rec.CurrentGUTI)
		if err != nil {
			t.Fatal(err)
		}
		guti.MTMSI = 1000 + uint32(len(recs))
		rec.IMSI, rec.CurrentGUTI = imsi, uecontext.SerialiseGUTI(guti)
		recs = append(recs, rec)
	}
	imsi := func(i int) string {
		return "31143500000" + string([]byte{'0', '0' + byte(i/100), '0' + byte(i/10%10), '0' + byte(i%10)})
	}
	for i := range n {
		add(imsi(i), time.Now().Add(-3*time.Hour))
	}
	for i := range 20 { // seen later, so restored first
		add(imsi(n+i), time.Now().Add(-time.Minute))
	}
	start := time.Now()
	srv, _, _, _ := restartedServer(t, recs...)
	if c := srv.ueManager.Count(); c != len(recs) {
		t.Fatalf("%d UEs restored, want %d", c, len(recs))
	}
	seen := map[int64]bool{}
	var last time.Time
	for _, ue := range srv.ueManager.List() {
		ue.Lock()
		if ue.ImplicitDetachTimerActive {
			seen[ue.ImplicitDetachDeadline.UnixMilli()] = true
			if ue.ImplicitDetachDeadline.After(last) {
				last = ue.ImplicitDetachDeadline
			}
		}
		ue.Unlock()
	}
	if len(seen) != n {
		t.Errorf("%d different deadlines, want %d", len(seen), n)
	}
	if want := start.Add(time.Second + (n-1)*restoredDetachInterval); !near(last, want) {
		t.Errorf("last detach after %v, want %v", last.Sub(start), want.Sub(start))
	}
}

func TestRestart_UEsNotRestored(t *testing.T) {
	seen := time.Now().Add(-time.Minute)
	t.Run("detached before the restart", func(t *testing.T) {
		rec := idleRecord(t, seen)
		rec.RecoveryState = models.RecoveryStateDetached
		if srv, _, _, _ := restartedServer(t, rec); srv.ueManager.Count() != 0 {
			t.Error("detached UE restored")
		}
	})
	t.Run("same GUTI", func(t *testing.T) {
		older, newer := idleRecord(t, seen.Add(-time.Minute)), idleRecord(t, seen)
		older.IMSI = "311435000070999"
		srv, _, _, _ := restartedServer(t, older, newer)
		ue, ok := srv.ueManager.GetByGUTI(newer.CurrentGUTI)
		if !ok || ue.IMSI != newer.IMSI || srv.ueManager.Count() != 1 {
			t.Errorf("GUTI belongs to %+v, %d UEs", ue, srv.ueManager.Count())
		}
	})
	t.Run("memory mode", func(t *testing.T) {
		srv, _, _, _ := restartedServer(t)
		srv.recoveryPersistent = false
		srv.store = nil
		srv.RestoreUEsAfterRestart()
		if srv.ueManager.Count() != 0 {
			t.Error("UE restored in memory mode")
		}
	})
}
