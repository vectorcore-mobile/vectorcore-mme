package s1ap

import (
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// hasUserPlaneToResume reports whether a registered UE's primary PDN still
// has the S-GW tunnel a resume needs. A context recovered after an MME
// restart has none: the S-GW S1-U tunnels and the other PDN connections are
// not persisted.
func hasUserPlaneToResume(ue *uecontext.Context) bool {
	ue.Lock()
	defer ue.Unlock()
	if ue.EMMState != emm.StateRegistered {
		return true // not ours to judge here
	}
	return ue.DefaultEBI != 0 && ue.SGWU_TEID != 0
}

// rejectAndDetachWithoutUserPlane rejects a TAU or Service Request from a
// registered UE whose context cannot serve it with EMM cause #10 "implicitly
// detached" and detaches it locally: its remaining sessions are deleted and
// its persisted recovery record is marked detached. The UE re-attaches and
// gets all its PDN connections (IMS included) back. #10 is honoured even
// without integrity protection (TS 24.301 §4.4.4.2), unlike #40, which a UE
// discards in an unprotected Service Reject and then retries indefinitely.
// The caller has verified the request's integrity.
func (s *Server) rejectAndDetachWithoutUserPlane(ue *uecontext.Context, procedure string, sendReject func(), log *zap.Logger) {
	ue.Lock()
	defaultEBI, sgwUTEID := ue.DefaultEBI, ue.SGWU_TEID
	ue.Unlock()
	log.Warn("s1ap: no user plane to resume (e.g. context recovered after MME restart); rejecting #10 and detaching",
		zap.String("procedure", procedure),
		zap.Uint8("default_ebi", defaultEBI),
		zap.Uint32("sgw_s1u_teid", sgwUTEID))
	sendReject()
	s.detachLocallyAfterReject(ue, "no-user-plane", log)
}

// rejectResumeWithoutBearers ends a Service Request whose resume found no
// bearer to set up: the UE is already bound to the new connection, so the
// Service Reject #10 is protected and sent there, and the UE is detached.
// Without this the Initial Context Setup was never sent and the UE got no
// answer at all.
func (s *Server) rejectResumeWithoutBearers(ue *uecontext.Context, enbAddr string, enbUEID uint32, procedure string, log *zap.Logger) {
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()
	log.Warn("s1ap: resume found no bearer to set up; rejecting #10 and detaching",
		zap.String("procedure", procedure))
	if err := s.sendProtectedServiceRejectForUE(ue, mmeUEID, enbUEID, enbAddr, emm.CauseImplicitlyDetached, "Service Reject (no bearer to resume)"); err != nil {
		log.Warn("s1ap: Service Reject #10 not sent", zap.Error(err))
	}
	metrics.NASProceduresTotal.WithLabelValues(procedure, "reject").Inc()
	s.detachLocallyAfterReject(ue, "resume-no-bearer", log)
}

// verifyInitialNASIntegrity checks the MAC of an integrity-protected NAS
// message received in an Initial UE Message against ue's NAS security
// context, estimating the uplink COUNT from the sequence number as the idle
// TAU does. The stored COUNT is not advanced.
func verifyInitialNASIntegrity(ue *uecontext.Context, nasPDU []byte) bool {
	if len(nasPDU) < 7 {
		return false
	}
	switch nasPDU[0] >> 4 {
	case emm.SecurityHeaderIntegrityProtected, emm.SecurityHeaderIntegrityAndCipher:
	default:
		return false
	}
	ue.Lock()
	intAlg, encAlg := ue.IntAlg, ue.EncAlg
	knasInt := append([]byte(nil), ue.KNASint...)
	knasEnc := append([]byte(nil), ue.KNASenc...)
	stored := uint32(ue.ULNASCount)
	ue.Unlock()
	if len(knasInt) == 0 {
		return false
	}
	count := (stored & 0xFFFFFF00) | uint32(nasPDU[5])
	if count <= stored {
		count += 0x100
	}
	_, err := nas.Decode(nasPDU, intAlg, encAlg, knasInt, knasEnc, count)
	return err == nil
}
