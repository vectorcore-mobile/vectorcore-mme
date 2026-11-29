package s1ap

import (
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// A UE that asks for a PDN connection to an APN the MME still holds has lost
// that connection on its side (local deactivation after a radio or bearer
// status mismatch). Rejecting it would lock the UE out of the APN until it
// re-attaches; for IMS that is lost VoLTE. TS 24.301 §6.5.1.3 lets the
// network instead deactivate the existing PDN locally, without notifying the
// UE, and proceed with the request. The request waits until the old session
// is deleted, so the P-GW never sees both at once.

// defaultPDNReplacementTimeout bounds the wait for the old session's Delete
// Session Response; Server.pdnReplacementTimeout overrides it (tests).
const defaultPDNReplacementTimeout = 5 * time.Second

type deferredPDNRequest struct {
	ue        *uecontext.Context
	req       *esm.PDNConnectivityRequest
	apn       string
	linkedEBI uint8
	timer     *time.Timer
	log       *zap.Logger
}

func (s *Server) pdnReplacementWait() time.Duration {
	if s.pdnReplacementTimeout > 0 {
		return s.pdnReplacementTimeout
	}
	return defaultPDNReplacementTimeout
}

// replaceStalePDNLocked decides whether a PDN Connectivity Request for an APN
// with an existing PDN can wait for that PDN to go instead of being rejected.
// It returns the old default EBI when the request was deferred, and whether
// the old PDN must now be deactivated by the caller (after unlocking).
// The primary PDN and a PDN still being activated are not replaced.
func (s *Server) replaceStalePDNLocked(ue *uecontext.Context, existing *uecontext.PDNContext, req *esm.PDNConnectivityRequest, apn string, log *zap.Logger) (linkedEBI uint8, startCleanup bool, deferred bool) {
	if existing == nil || existing.DefaultEBI == 0 || existing.DefaultEBI == ue.DefaultEBI {
		return 0, false, false
	}
	inProgress := pdnDisconnectInProgress(existing)
	if !inProgress && !existing.NASAccepted {
		return 0, false, false // activation still pending: a retransmitted request
	}
	if !inProgress {
		existing.DisconnectRequested = true
		existing.DisconnectByNetwork = true
		existing.DisconnectNASAccepted = true // no ESM signalling to the UE
		existing.DisconnectPTI = 0
		existing.State = "pdn-disconnect-deactivate-accepted"
	}
	mmeUEID := ue.MMEUES1APID
	d := &deferredPDNRequest{ue: ue, req: req, apn: apn, linkedEBI: existing.DefaultEBI, log: log}
	if prior, loaded := s.deferredPDNRequests.Swap(mmeUEID, d); loaded {
		if p := prior.(*deferredPDNRequest); p.timer != nil {
			p.timer.Stop() // a repeated request replaces the waiting one
		}
	}
	d.timer = time.AfterFunc(s.pdnReplacementWait(), func() { s.onPDNReplacementTimeout(mmeUEID, d) })
	return existing.DefaultEBI, !inProgress, true
}

// resumeDeferredPDNRequest runs a deferred PDN Connectivity Request once the
// PDN it waited for has been removed.
func (s *Server) resumeDeferredPDNRequest(mmeUEID uint32, removedLinkedEBI uint8) {
	v, ok := s.deferredPDNRequests.Load(mmeUEID)
	if !ok {
		return
	}
	d := v.(*deferredPDNRequest)
	if d.linkedEBI != removedLinkedEBI || !s.deferredPDNRequests.CompareAndDelete(mmeUEID, d) {
		return
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	if current, ok := s.ueManager.GetByMMEID(mmeUEID); !ok || current != d.ue {
		return
	}
	d.log.Info("s1ap: stale PDN removed; resuming PDN Connectivity Request",
		zap.String("apn", d.apn), zap.Uint8("old_default_ebi", removedLinkedEBI), zap.Uint8("pti", d.req.ProcedureTransactionID))
	if err := s.handlePDNConnectivityRequest(d.ue, d.req, d.log); err != nil {
		d.log.Warn("s1ap: resumed PDN Connectivity Request failed", zap.String("apn", d.apn), zap.Error(err))
	}
}

// onPDNReplacementTimeout drops the old PDN locally when its session was not
// deleted in time (no DSRsp, or its E-RAB release never completed), so the
// waiting request is not held forever.
func (s *Server) onPDNReplacementTimeout(mmeUEID uint32, d *deferredPDNRequest) {
	if v, ok := s.deferredPDNRequests.Load(mmeUEID); !ok || v.(*deferredPDNRequest) != d {
		return
	}
	ue := d.ue
	ue.Lock()
	removable := false
	for _, pdn := range ue.PDNs {
		if pdn != nil && pdn.DefaultEBI == d.linkedEBI {
			pdn.State = "pdn-disconnect-delete-session-pending"
			removable = true
		}
	}
	ue.Unlock()
	d.log.Warn("s1ap: stale PDN not released in time; removing it locally",
		zap.String("apn", d.apn), zap.Uint8("old_default_ebi", d.linkedEBI), zap.Bool("present", removable))
	if !removable || !s.cleanupDisconnectedPDN(mmeUEID, d.linkedEBI, "pdn-replacement-timeout") {
		s.resumeDeferredPDNRequest(mmeUEID, d.linkedEBI)
	}
}
