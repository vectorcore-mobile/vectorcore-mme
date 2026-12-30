package s1ap

import (
	"context"
	"sort"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/repository"
)

const (
	// restoredDetachInterval spreads the implicit detaches that a restart
	// would otherwise make due at the same time: each sends a Purge-UE-Request
	// and Delete Session Requests.
	restoredDetachInterval = 50 * time.Millisecond

	// restoredSessionMaxAge is the age of the last contact with a UE up to
	// which its S-GW session is restored. Later the S-GW may have given the
	// TEID to a session of another UE, which a detach would then delete.
	restoredSessionMaxAge = 24 * time.Hour
)

// RestoreUEsAfterRestart restores all UEs that were registered before the
// restart and restarts their reachability timers, so that a UE that never
// comes back is implicitly detached and purged at the HSS (TS 23.401 §4.3.5,
// §5.3.9.3). It must run before Start.
func (s *Server) RestoreUEsAfterRestart() {
	if !s.recoveryPersistent || s.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	recs, err := s.store.ListUERecoveryRecords(ctx, repository.UERecoveryFilter{StaleOnly: true})
	if err != nil {
		s.log.Error("s1ap: UEs not restored after restart: recovery records not read", zap.Error(err))
		return
	}
	sessions, err := s.store.ListSessionRecoveryRecords(ctx, "")
	if err != nil {
		// Without its session a detached UE would leave it at the S-GW. Each
		// UE is still restored when it returns.
		s.log.Error("s1ap: UEs not restored after restart: session records not read", zap.Error(err))
		return
	}
	sessionOf := make(map[string]*models.SessionRecoveryRecord, len(sessions))
	for i := range sessions {
		if _, ok := sessionOf[sessions[i].IMSI]; !ok { // most recently updated first
			sessionOf[sessions[i].IMSI] = &sessions[i]
		}
	}
	// If two records have the same GUTI, the UE seen last has it.
	sort.SliceStable(recs, func(i, j int) bool { return lastSeen(&recs[i]).After(lastSeen(&recs[j])) })

	now := time.Now().UTC()
	restored, moved, failed := 0, 0, 0
	for i := range recs {
		rec := &recs[i]
		if _, taken := s.ueManager.GetByGUTI(rec.CurrentGUTI); taken {
			s.log.Warn("s1ap: UE not restored after restart: GUTI is in use",
				zap.String("imsi", rec.IMSI), zap.String("guti", rec.CurrentGUTI))
			failed++
			continue
		}
		sess := sessionOf[rec.IMSI]
		// The last contact of a connected UE is later than its record.
		if rec.LastECMState != emm.ECMConnected.String() && now.Sub(lastSeen(rec)) > restoredSessionMaxAge {
			sess = nil
		}
		ue, ok := s.restoreUE(rec, sess)
		if !ok {
			failed++
			continue
		}
		if s.setRestartDeadline(rec, now, time.Duration(moved)*restoredDetachInterval) {
			moved++
		}
		s.RestoreReachability(ue, *rec)
		restored++
	}
	s.log.Info("s1ap: UEs restored after restart",
		zap.Int("restored", restored), zap.Int("timers_from_restart", moved), zap.Int("not_restored", failed))
}

// setRestartDeadline sets the deadline from which the timers of a restored UE
// run: the one in the record, or one that counts from the restart plus offset.
// It reports whether it is the latter.
func (s *Server) setRestartDeadline(rec *models.UERecoveryRecord, now time.Time, offset time.Duration) bool {
	reachable := time.Duration(s.mobileReachableSeconds()) * time.Second
	grace := time.Duration(s.emmTimersCfg.ImplicitDetachSeconds) * time.Second

	// A detach that the restart interrupted is done again from its start.
	implicit := rec.TerminalCleanupActive || rec.ImplicitDetachDeadline != nil || rec.ReachabilityState == "implicit-detach-pending"
	rec.TerminalCleanupActive, rec.TerminalCleanupDeadline = false, nil

	if !implicit {
		if rec.LastECMState == emm.ECMConnected.String() {
			deadline := now.Add(reachable + offset) // idle since the restart
			rec.MobileReachableDeadline = &deadline
			return true
		}
		// Records of MME 1.6.0 and before have no deadline or an earlier one,
		// but they too were written when the UE became idle.
		if rec.LastSeenAt != nil {
			deadline := rec.LastSeenAt.Add(reachable)
			if rec.MobileReachableDeadline == nil || deadline.After(*rec.MobileReachableDeadline) {
				rec.MobileReachableDeadline = &deadline
			}
		}
		if rec.MobileReachableDeadline != nil && rec.MobileReachableDeadline.After(now) {
			return false
		}
	}
	// Not at once: the UE had no MME while this one was down, and the HSS may
	// not be connected yet.
	deadline := now.Add(grace + offset)
	if rec.ImplicitDetachDeadline != nil && rec.ImplicitDetachDeadline.After(deadline) {
		return false
	}
	rec.ImplicitDetachDeadline = &deadline
	return true
}

func lastSeen(rec *models.UERecoveryRecord) time.Time {
	if rec.LastSeenAt == nil {
		return time.Time{}
	}
	return *rec.LastSeenAt
}
