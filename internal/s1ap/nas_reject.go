package s1ap

import (
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

// releaseRejectedUE ends a procedure the MME has just answered with a
// terminal NAS reject (Attach, Authentication, TAU or Service Reject): it
// releases the UE's S1 signalling connection with UE Context Release Command
// (MME-initiated S1 release, TS 23.401 §5.3.5) and removes the context.
// Without the release the eNB keeps the UE context and RRC connection until
// its own supervision expires.
//
// The reject must already be queued. All S1AP to one eNB goes through one
// ordered send path on one SCTP stream, so the eNB receives the NAS PDU before
// the release. nasCause is an S1AP NAS cause (ies.CauseNAS*).
func (s *Server) releaseRejectedUE(ue *uecontext.Context, nasCause uint8) {
	s.releaseAndRemoveUE(ue, ies.CauseGroupNAS, nasCause, "nas-reject")
}

// releaseAndRemoveUE sends UE Context Release Command for the UE's current
// S1 connection, if any, and removes the context at once. The eNB's UE
// Context Release Complete then names a context that no longer exists; it is
// remembered so that Release Complete is accepted silently instead of being
// answered with Error Indication (unknown MME UE S1AP ID).
func (s *Server) releaseAndRemoveUE(ue *uecontext.Context, group ies.CauseGroup, cause uint8, reason string) {
	ue.Lock()
	mmeUEID, enbAddr, enbUEID := ue.MMEUES1APID, ue.ENBGlobalID, ue.ENBS1APID
	ue.Unlock()
	if enbAddr != "" {
		s.log.Info("s1ap: releasing S1 connection and removing UE context",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint32("enb_ue_id", enbUEID),
			zap.String("remote", enbAddr),
			zap.String("reason", reason),
			zap.Uint8("cause_group", uint8(group)),
			zap.Uint8("cause", cause))
		s.noteReleasedS1Connection(enbAddr, mmeUEID, enbUEID)
		s.sendUEContextReleaseCommandCause(enbAddr, mmeUEID, enbUEID, group, cause)
	}
	s.ueManager.Remove(ue)
}

// releasedS1Key names one S1 connection released after its context was removed.
type releasedS1Key struct {
	enbAddr string
	mmeUEID uint32
	enbUEID uint32
}

// defaultReleasedS1ConnectionTTL bounds how long such a connection is
// remembered while waiting for the eNB's UE Context Release Complete.
// Server.releasedS1TTL overrides it when set (tests).
const defaultReleasedS1ConnectionTTL = 30 * time.Second

func (s *Server) noteReleasedS1Connection(enbAddr string, mmeUEID, enbUEID uint32) {
	key := releasedS1Key{enbAddr: enbAddr, mmeUEID: mmeUEID, enbUEID: enbUEID}
	token := new(int)
	s.releasedS1Connections.Store(key, token)
	ttl := s.releasedS1TTL
	if ttl <= 0 {
		ttl = defaultReleasedS1ConnectionTTL
	}
	time.AfterFunc(ttl, func() {
		s.releasedS1Connections.CompareAndDelete(key, token)
	})
}

// takeReleasedS1Connection reports, and forgets, a connection released by
// releaseAndRemoveUE. A Release Complete without an eNB UE S1AP ID matches on
// the MME UE S1AP ID alone.
func (s *Server) takeReleasedS1Connection(enbAddr string, mmeUEID, enbUEID uint32) bool {
	if enbUEID != 0 {
		_, ok := s.releasedS1Connections.LoadAndDelete(releasedS1Key{enbAddr: enbAddr, mmeUEID: mmeUEID, enbUEID: enbUEID})
		return ok
	}
	found := false
	s.releasedS1Connections.Range(func(k, _ any) bool {
		key := k.(releasedS1Key)
		if key.enbAddr == enbAddr && key.mmeUEID == mmeUEID {
			s.releasedS1Connections.Delete(key)
			found = true
			return false
		}
		return true
	})
	return found
}

// detachLocallyAfterReject finishes a registered UE that a reject has
// deregistered on the UE side (e.g. TAU Reject #12): it follows the detach
// lifecycle without a Detach Accept. Every PDN session is deleted, the S1
// connection is released, and the context is removed on UE Context Release
// Complete or when the detach release guard expires.
func (s *Server) detachLocallyAfterReject(ue *uecontext.Context, reason string, log *zap.Logger) {
	s.cancelReachabilityForDetach(ue)
	ue.Lock()
	mmeUEID, enbAddr, enbUEID, imsi := ue.MMEUES1APID, ue.ENBGlobalID, ue.ENBS1APID, ue.IMSI
	ue.SetEMMState(emm.StateDeregisteredInitiated)
	ue.AttachStep = uecontext.AttachStepNone
	// Set before any DSR goes out: a fast S-GW answer must not remove the
	// context while the eNB still owes a UE Context Release Complete.
	ue.DetachS1ReleasePending = enbAddr != ""
	ue.Unlock()
	log.Info("emm: UE deregistered by reject; detaching locally",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.String("reason", reason))
	metrics.NASProceduresTotal.WithLabelValues("LocalDetach", reason).Inc()
	if s.s6a != nil {
		s.s6a.AbortSLgPositioning(mmeUEID)
	}
	// The VLR must stop paging this MME for the UE. No Purge UE: the UE
	// re-attaches straight away, and a PUR racing its ULR could leave the
	// HSS marking it purged.
	s.sendSGsNetworkDetachIndication(ue, false, reason, log)
	s.sendDeleteSessionsForDetach(ue)
	if enbAddr != "" {
		s.sendDetachUEContextReleaseCommand(ue, enbAddr, mmeUEID, enbUEID)
		return
	}
	if s.detachedUEDeleteSessionsComplete(mmeUEID) {
		s.cleanupDetachedUE(mmeUEID, reason)
	}
}
