package s1ap

import (
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// resumeMBRTimeout bounds the wait for the Modify Bearer Responses that
// follow a Service Request or active-flag TAU.
var resumeMBRTimeout = 5 * time.Second

// clearIdleModifyBearerFailuresLocked forgets Modify Bearer failures from an
// earlier connection when the UE resumes from ECM-IDLE. A failure only says
// that the S-GW did not get that connection's eNB tunnel; the resume sets up
// new tunnels and sends a new Modify Bearer Request. Kept, the flag left the
// PDN (typically IMS) out of every later resume and blocked its dedicated
// bearers until re-attach. A lost session is handled when that resume's
// Modify Bearer Request comes back Context Not Found.
func clearIdleModifyBearerFailuresLocked(ue *uecontext.Context) []uint8 {
	var cleared []uint8
	for _, pdn := range sortedPDNContextsLocked(ue) {
		if pdn == nil || !pdn.ModifyBearerFailed || pdnDisconnectInProgress(pdn) {
			continue
		}
		pdn.ModifyBearerFailed = false
		pdn.ModifyBearerSent = false
		pdn.ModifyBearerDeferred = false
		pdn.ModifyBearerFallbackSent = false
		pdn.ModifyBearerRetryAttempts = 0
		if pdn.State == "modify-bearer-failed" {
			pdn.State = "idle"
		}
		cleared = append(cleared, pdn.DefaultEBI)
	}
	return cleared
}

// sendResumeMBRs sends one Modify Bearer Request per S-GW session after a
// resume's Initial Context Setup and handles the outcome.
func (s *Server) sendResumeMBRs(ue *uecontext.Context, mmeUEID uint32, groups []serviceRequestMBRGroup, kind string, log *zap.Logger) {
	reqs := make([]*gtpv2.ModifyBearerRequest, 0, len(groups))
	for _, group := range groups {
		if group.sgwcTEID == 0 || len(group.bearers) == 0 {
			continue
		}
		reqs = append(reqs, &gtpv2.ModifyBearerRequest{
			SGWAddress: group.sgwAddr,
			SGWC_TEID:  group.sgwcTEID,
			Bearers:    append([]gtpv2.ModifyBearer(nil), group.bearers...),
			RATType:    gtpv2.RATTypeEUTRAN,
		})
	}
	if len(reqs) == 0 {
		return
	}
	s.sendSessionMBRs(mmeUEID, kind, reqs, resumeMBRTimeout, func(results []sessionMBRResult) {
		s.handleResumeMBRResults(ue, kind, results, log)
	})
}

// resumeMBRSessionLost reports whether the S-GW answered that the session,
// or the default bearer it was asked about, does not exist.
func resumeMBRSessionLost(res sessionMBRResult, defaultEBI uint8) bool {
	resp := res.Response
	if resp == nil {
		return false
	}
	if resp.Cause == gtpv2.CauseContextNotFound {
		return true
	}
	if resp.EBI == defaultEBI && resp.BearerCause == gtpv2.CauseContextNotFound {
		return true
	}
	for _, b := range resp.ModifiedBearers {
		if b.EBI == defaultEBI && b.Cause == gtpv2.CauseContextNotFound {
			return true
		}
	}
	for _, b := range resp.RemovedBearers {
		if b.EBI == defaultEBI && b.Cause == gtpv2.CauseContextNotFound {
			return true
		}
	}
	return false
}

func ebiIn(ebis []uint8, ebi uint8) bool {
	for _, e := range ebis {
		if e == ebi {
			return true
		}
	}
	return false
}

// handleResumeMBRResults marks the resumed PDNs ready, and releases a
// secondary PDN whose session the S-GW no longer has with Deactivate EPS
// Bearer Context Request, cause #39 "reactivation requested", so the UE
// re-establishes it (TS 24.301 §6.4.4.2). A lost primary PDN session
// detaches the UE with "re-attach required".
func (s *Server) handleResumeMBRResults(ue *uecontext.Context, kind string, results []sessionMBRResult, log *zap.Logger) {
	var lost []uint8
	primaryLost := false
	ue.Lock()
	for _, res := range results {
		for _, pdn := range sortedPDNContextsLocked(ue) {
			if pdn == nil || pdn.DefaultEBI == 0 || pdn.SGWC_TEID != res.SGWC_TEID || !ebiIn(res.EBIs, pdn.DefaultEBI) {
				continue
			}
			if pdnDisconnectInProgress(pdn) {
				continue
			}
			switch {
			case res.Err == nil:
				pdn.ModifyBearerFailed = false
				pdn.ModifyBearerAccepted = true
				pdn.LastSuccessfulS11Procedure = "modify-bearer-response"
				if pdn.ERABEstablished && pdn.State == "access-established" {
					pdn.State = "active"
				}
			case resumeMBRSessionLost(res, pdn.DefaultEBI):
				if pdn.DefaultEBI == ue.DefaultEBI {
					log.Warn("s1ap: resume Modify Bearer: primary PDN session not found at S-GW (e.g. S-GW restart)",
						zap.String("kind", kind), zap.String("apn", pdn.APN), zap.Uint8("ebi", pdn.DefaultEBI))
					primaryLost = true
					continue
				}
				pdn.ModifyBearerAccepted = false
				pdn.ModifyBearerFailed = true
				pdn.State = "modify-bearer-failed"
				lost = append(lost, pdn.DefaultEBI)
			default:
				log.Warn("s1ap: resume Modify Bearer failed",
					zap.String("kind", kind), zap.String("apn", pdn.APN), zap.Uint8("ebi", pdn.DefaultEBI), zap.Error(res.Err))
			}
		}
	}
	ue.Unlock()
	if primaryLost {
		// The primary PDN owns the UE-level session and cannot be released
		// on its own: detach with "re-attach required", which deletes every
		// session, the lost secondary ones included.
		if s.detachUEByNetwork(ue, kind+"_primary_context_not_found", log) {
			return
		}
	}
	for _, ebi := range lost {
		s.disconnectPDNByNetworkWithCause(ue, ebi, esm.ESMCauseReactivationRequested, kind+"_modify_bearer_context_not_found", log)
	}
}

// planResumeERABFailuresLocked deactivates locally the bearers the eNB did
// not set up in a resume's Initial Context Setup. The UE locally deactivates
// EPS bearer contexts that got no user plane radio bearer (TS 24.301
// §5.6.1.4.1, §5.5.3.2.4); keeping them in the MME would leave the PDN
// connection half-alive. The primary and last PDN are kept, as for a UE
// bearer status report. Runs before the failures are applied to the bearers.
func (s *Server) planResumeERABFailuresLocked(ue *uecontext.Context, failures []ERABSetupFailure) ueReportedBearerSync {
	if len(failures) == 0 {
		return ueReportedBearerSync{}
	}
	status := &emm.EPSBearerContextStatus{Bitmap: 0xFFFF}
	for _, f := range failures {
		if f.EBI <= 15 {
			status.Bitmap &^= 1 << f.EBI
		}
	}
	return s.planUEReportedBearerSyncLocked(ue, status, "resume-erab-setup-failed")
}
