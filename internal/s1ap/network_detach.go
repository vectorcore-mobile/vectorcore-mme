package s1ap

import (
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// t3422Duration is the network-initiated Detach Request retransmission timer
// (TS 24.301 §10.2: 6 s).
var t3422Duration = 6 * time.Second

// t3422MaxRetransmissions: on the fifth T3422 expiry the detach is aborted
// and completed locally (TS 24.301 §5.5.2.3.4 c).
const t3422MaxRetransmissions = 4

// detachUEByNetwork detaches a registered UE on the MME's initiative with
// detach type "re-attach required" (TS 23.401 §5.3.8.3, TS 24.301
// §5.5.2.3): used when the UE has lost its primary PDN connection, which
// owns the UE-level session and cannot be released on its own. The UE
// re-attaches and gets all its PDN connections back.
//
// Every PDN session is deleted and the VLR is told straight away, together
// with the Detach Request. A connected UE gets the Detach Request under
// T3422; its Detach Accept (or the last T3422 expiry) releases the S1
// connection and the context goes on UE Context Release Complete. An idle UE
// is detached locally without paging: its next TAU or Service Request finds
// no context and is rejected, which makes it re-attach. No Purge UE: the UE
// is expected back at once. Returns false if the UE is not registered or a
// detach already claimed it. The caller must not hold the UE lock.
func (s *Server) detachUEByNetwork(ue *uecontext.Context, reason string, log *zap.Logger) bool {
	ue.Lock()
	if ue.EMMState != emm.StateRegistered || ue.ImplicitDetachCleanupStarted || ue.NetworkDetachPending {
		ue.Unlock()
		return false
	}
	mmeUEID, enbAddr, imsi := ue.MMEUES1APID, ue.ENBGlobalID, ue.IMSI
	connected := enbAddr != ""
	ue.SetEMMState(emm.StateDeregisteredInitiated)
	ue.AttachStep = uecontext.AttachStepNone
	ue.NetworkDetachPending = connected
	ue.NetworkDetachRetry = 0
	// Set before any DSR goes out: a fast S-GW answer must not remove the
	// context while the eNB still owes a UE Context Release Complete.
	ue.DetachS1ReleasePending = connected
	ue.Unlock()
	s.cancelReachabilityForDetach(ue)

	log.Warn("emm: network-initiated detach (re-attach required)",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.String("reason", reason),
		zap.Bool("connected", connected))
	metrics.NASProceduresTotal.WithLabelValues("NetworkDetach", reason).Inc()
	if s.s6a != nil {
		s.s6a.AbortSLgPositioning(mmeUEID)
	}
	s.sendSGsNetworkDetachIndication(ue, false, reason, log)
	s.sendDeleteSessionsForDetach(ue)
	if connected {
		s.sendNetworkDetachRequest(ue, log)
		return true
	}
	if s.detachedUEDeleteSessionsComplete(mmeUEID) {
		s.cleanupDetachedUE(mmeUEID, reason)
	}
	return true
}

// sendNetworkDetachRequest sends (or resends) the protected Detach Request
// and (re)starts T3422. Each transmission uses a fresh downlink NAS COUNT.
func (s *Server) sendNetworkDetachRequest(ue *uecontext.Context, log *zap.Logger) {
	plain := emm.EncodeNetworkDetachRequest(emm.NetworkDetachTypeReattachRequired)
	owner := ue
	ue.Lock()
	if !ue.NetworkDetachPending {
		ue.Unlock()
		return
	}
	mmeUEID, enbAddr, enbUEID := ue.MMEUES1APID, ue.ENBGlobalID, ue.ENBS1APID
	retry := ue.NetworkDetachRetry
	dlCount := uint32(ue.DLNASCount)
	protected, err := nas.EncodeIntegrityAndCiphered(plain, ue.IntAlg, ue.EncAlg, ue.KNASint, ue.KNASenc, dlCount)
	if err == nil {
		ue.DLNASCount.Increment()
		ue.LastDownlinkNASMessage = "Detach Request (re-attach required)"
		ue.StartTimer(uecontext.TimerT3422, t3422Duration, func() { s.onT3422Expiry(mmeUEID, owner, log) })
	}
	ue.Unlock()
	if err != nil {
		log.Warn("emm: Detach Request not protected; releasing the UE", zap.Uint32("mme_ue_id", mmeUEID), zap.Error(err))
		s.finishNetworkDetach(ue, "protect-failed", log)
		return
	}
	if enbAddr == "" {
		s.finishNetworkDetach(ue, "no-s1-connection", log)
		return
	}
	if err := s.sendDownlinkNASTransport(enbAddr, mmeUEID, enbUEID, protected); err != nil {
		log.Warn("emm: Detach Request send failed", zap.Uint32("mme_ue_id", mmeUEID), zap.Error(err))
		return // T3422 retries
	}
	log.Info("emm: Detach Request sent (re-attach required)",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("dl_nas_count", dlCount),
		zap.Int("retransmission", retry))
}

func (s *Server) onT3422Expiry(mmeUEID uint32, owner *uecontext.Context, log *zap.Logger) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok || ue != owner {
		return
	}
	ue.Lock()
	if !ue.NetworkDetachPending {
		ue.Unlock()
		return
	}
	ue.NetworkDetachRetry++
	retry := ue.NetworkDetachRetry
	ue.Unlock()
	if retry > t3422MaxRetransmissions {
		log.Warn("emm: T3422 expired; no Detach Accept, completing the detach locally",
			zap.Uint32("mme_ue_id", mmeUEID), zap.Int("expiries", retry))
		s.finishNetworkDetach(ue, "t3422-expired", log)
		return
	}
	log.Info("emm: T3422 expired; retransmitting Detach Request",
		zap.Uint32("mme_ue_id", mmeUEID), zap.Int("retransmission", retry))
	s.sendNetworkDetachRequest(ue, log)
}

// finishNetworkDetach ends a pending network-initiated detach: T3422 stops
// and the S1 connection is released; the context is removed on UE Context
// Release Complete (or the release guard). A no-op if no network detach is
// pending.
func (s *Server) finishNetworkDetach(ue *uecontext.Context, why string, log *zap.Logger) bool {
	ue.Lock()
	if !ue.NetworkDetachPending {
		ue.Unlock()
		return false
	}
	ue.NetworkDetachPending = false
	ue.StopTimer(uecontext.TimerT3422)
	mmeUEID, enbAddr, enbUEID := ue.MMEUES1APID, ue.ENBGlobalID, ue.ENBS1APID
	ue.Unlock()
	log.Info("emm: network-initiated detach completed",
		zap.Uint32("mme_ue_id", mmeUEID), zap.String("how", why))
	if enbAddr != "" {
		s.sendDetachUEContextReleaseCommand(ue, enbAddr, mmeUEID, enbUEID)
		return true
	}
	ue.Lock()
	ue.DetachS1ReleasePending = false
	ue.Unlock()
	if s.detachedUEDeleteSessionsComplete(mmeUEID) {
		s.cleanupDetachedUE(mmeUEID, "network-detach-"+why)
	}
	return true
}

// processDetachAccept handles the UE's Detach Accept to a network-initiated
// Detach Request. It may arrive without integrity protection (TS 24.301
// §4.4.4.3).
func (s *Server) processDetachAccept(ue *uecontext.Context, log *zap.Logger) error {
	if !s.finishNetworkDetach(ue, "detach-accept", log) {
		log.Info("emm: Detach Accept with no network-initiated detach pending; ignored")
	}
	return nil
}

// abortNetworkDetachForUEDetach stops T3422 when the UE's own Detach Request
// crosses the network's: the UE-initiated detach takes over and is answered
// with Detach Accept (TS 24.301 §5.5.2.3.5).
func abortNetworkDetachForUEDetach(ue *uecontext.Context) bool {
	ue.Lock()
	defer ue.Unlock()
	if !ue.NetworkDetachPending {
		return false
	}
	ue.NetworkDetachPending = false
	ue.StopTimer(uecontext.TimerT3422)
	return true
}
