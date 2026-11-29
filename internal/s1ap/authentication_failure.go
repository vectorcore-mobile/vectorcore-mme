// Synch-failure resynchronisation flow and naming adapted from the Lodestar
// Networks fork of VectorCore MME (Apache-2.0).

package s1ap

import (
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

// processAuthFailure handles a NAS Authentication Failure (TS 24.301
// §5.4.2.7 items c, d, e). Only the first synch failure (#21) with a valid
// AUTS against the outstanding challenge is re-synchronised through the HSS;
// MAC failure (#20), non-EPS authentication unacceptable (#26), any other
// cause, a repeated synch failure or a failed re-synchronisation AIR end the
// procedure with Authentication Reject. The MME never verifies AUTS itself.
func (s *Server) processAuthFailure(ue *uecontext.Context, body []byte, log *zap.Logger) error {
	failure, decErr := emm.DecodeAuthenticationFailure(body)

	ue.Lock()
	if ue.AttachStep != uecontext.AttachStepWaitingAuthResp {
		step := ue.AttachStep
		ue.Unlock()
		log.Warn("s1ap: Authentication Failure without an outstanding Authentication Request; ignored",
			zap.Uint8("attach_step", step))
		return nil
	}
	stopT3460Locked(ue)
	var cause uint8
	var resync []byte
	if decErr == nil {
		cause = failure.Cause
		if cause == emm.CauseSynchFailure && len(failure.AUTS) == emm.AUTSLength &&
			len(ue.RAND) == 16 && ue.AuthResyncAttempts == 0 {
			resync = make([]byte, 0, 16+emm.AUTSLength)
			resync = append(resync, ue.RAND...)
			resync = append(resync, failure.AUTS...)
			ue.AuthResyncAttempts++
		}
	}
	resyncAttempts := ue.AuthResyncAttempts
	// Every outstanding vector is now unusable: a re-synchronisation needs
	// fresh vectors (§5.4.2.7 item e), and a rejected UE needs none. Clearing
	// them also stops a late Authentication Response from passing.
	ue.RAND, ue.XRES, ue.AUTN = nil, nil, nil
	if resync != nil {
		ue.AttachStep = uecontext.AttachStepWaitingAIA
	} else {
		ue.AttachStep = uecontext.AttachStepNone
	}
	ue.Unlock()

	fields := []zap.Field{
		zap.Uint8("emm_cause", cause),
		zap.String("emm_cause_name", emm.CauseName(cause)),
		zap.Bool("resynchronization", resync != nil),
		zap.Uint8("resync_attempts", resyncAttempts),
	}
	if decErr != nil {
		log.Warn("s1ap: Authentication Failure undecodable; rejecting", zap.Error(decErr))
		s.rejectAuthentication(ue, "auth_failure_malformed", log)
		return nil
	}
	if resync != nil {
		log.Warn("s1ap: Authentication Failure: synch failure, re-synchronising with the HSS", fields...)
		if err := s.sendResynchronizationAIRForUE(ue, resync); err != nil {
			log.Warn("s1ap: re-synchronisation AIR failed; rejecting", zap.Error(err))
			s.rejectAuthentication(ue, "resync_air_failed", log)
			return nil
		}
		metrics.NASProceduresTotal.WithLabelValues("Authentication", "resync").Inc()
		return nil
	}
	log.Warn("s1ap: Authentication Failure from UE; rejecting", fields...)
	reason := "auth_failure"
	switch {
	case cause == emm.CauseSynchFailure && resyncAttempts > 0:
		reason = "repeated_synch_failure"
	case cause == emm.CauseSynchFailure:
		reason = "synch_failure_without_auts"
	case cause == emm.CauseMACFailure:
		reason = "mac_failure"
	case cause == emm.CauseNonEPSAuthenticationUnacceptable:
		reason = "non_eps_auth_unacceptable"
	}
	s.rejectAuthentication(ue, reason, log)
	return nil
}

// rejectAuthentication ends the authentication procedure with a plain
// Authentication Reject (TS 24.301 §5.4.2.5) and drops the UE context.
func (s *Server) rejectAuthentication(ue *uecontext.Context, reason string, log *zap.Logger) {
	ue.Lock()
	stopT3460Locked(ue)
	mmeUEID, enbAddr, enbUEID := ue.MMEUES1APID, ue.ENBGlobalID, ue.ENBS1APID
	ue.Unlock()
	log.Warn("s1ap: sending Authentication Reject", zap.String("reason", reason))
	s.sendDownlinkNASTransport(enbAddr, mmeUEID, enbUEID, emm.EncodeAuthenticationReject())
	metrics.NASProceduresTotal.WithLabelValues("Authentication", "reject_"+reason).Inc()
	s.releaseRejectedUE(ue, ies.CauseNASAuthentication)
}
