package s1ap

import (
	"fmt"
	"strings"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// ueReportedBearerSync is the MME's side of EPS bearer context status
// synchronisation: bearers active in the MME but reported inactive by the UE
// are deactivated locally, without ESM signalling to the UE (TS 24.301
// §5.5.3.2.4 for TAU, §5.6.1.4.1 for Extended Service Request). The UE has
// already dropped them; keeping them would leave a session on the S-GW/P-GW
// and block the UE from re-establishing the PDN connection.
type ueReportedBearerSync struct {
	// pdns are default EBIs of secondary PDN connections marked for local
	// deactivation; the session is deleted and the PDN removed.
	pdns []uint8
	// deleteCommands release dedicated bearers on the S-GW/P-GW; the MME has
	// already removed them.
	deleteCommands []*gtpv2.DeleteBearerCommand
	// keptDefault is the primary (or last remaining) PDN's default EBI when
	// the UE reported it inactive; it is not deactivated here.
	keptDefault uint8
	details     []string
}

func (p ueReportedBearerSync) summary() string {
	if len(p.details) == 0 {
		return "none"
	}
	return strings.Join(p.details, "; ")
}

// planUEReportedBearerSyncLocked marks what status reports inactive. The
// caller holds the UE lock and runs executeUEReportedBearerSync afterwards.
func (s *Server) planUEReportedBearerSyncLocked(ue *uecontext.Context, status *emm.EPSBearerContextStatus, reason string) ueReportedBearerSync {
	var plan ueReportedBearerSync
	if ue == nil || status == nil {
		return plan
	}
	activePDNs := 0
	primaryInMap := false
	for _, pdn := range ue.PDNs {
		if pdn != nil && pdn.DefaultEBI != 0 && !tauPDNIsInactiveForStatusSync(pdn) {
			activePDNs++
		}
		if pdn != nil && pdn.DefaultEBI == ue.DefaultEBI {
			primaryInMap = true
		}
	}
	if !primaryInMap && ue.DefaultEBI != 0 && ue.SGWC_TEID != 0 {
		activePDNs++ // primary held only in the UE-level fields
	}
	deactivating := make(map[uint8]bool)
	for _, pdn := range sortedPDNContextsLocked(ue) {
		if pdn == nil || pdn.DefaultEBI == 0 || status.HasEBI(pdn.DefaultEBI) || tauPDNIsInactiveForStatusSync(pdn) {
			continue
		}
		// The primary PDN owns the UE-level session state, and the last
		// remaining PDN cannot go without EMM-REGISTERED without PDN.
		if pdn.DefaultEBI == ue.DefaultEBI || activePDNs-len(plan.pdns) <= 1 {
			plan.keptDefault = pdn.DefaultEBI
			plan.details = append(plan.details, fmt.Sprintf("pdn(apn=%s,ebi=%d) kept: primary or last PDN", pdn.APN, pdn.DefaultEBI))
			continue
		}
		pdn.DisconnectRequested = true
		pdn.DisconnectByNetwork = true
		pdn.DisconnectNASAccepted = true // no ESM signalling to the UE
		pdn.DisconnectPTI = 0
		pdn.State = "pdn-disconnect-deactivate-accepted"
		deactivating[pdn.DefaultEBI] = true
		plan.pdns = append(plan.pdns, pdn.DefaultEBI)
		plan.details = append(plan.details, fmt.Sprintf("pdn(apn=%s,ebi=%d) deactivated locally", pdn.APN, pdn.DefaultEBI))
	}

	var dedicated []uint8
	for _, ebi := range sortedDedicatedBearerEBIsLocked(ue) {
		proc := ue.DedicatedBearers[ebi]
		if proc == nil || proc.AssignedEBI == 0 || status.HasEBI(proc.AssignedEBI) || tauDedicatedBearerInactive(proc) {
			continue
		}
		if deactivating[proc.LinkedEBI] {
			continue // released with its PDN connection
		}
		dedicated = append(dedicated, proc.AssignedEBI)
	}
	if len(dedicated) > 0 {
		// Commands are built while the bearers still name their session.
		cmds, _ := s.deleteBearerCommandsLocked(ue, dedicated, reason)
		plan.deleteCommands = cmds
		for _, ebi := range dedicated {
			if proc := ue.DedicatedBearers[ebi]; proc != nil {
				stopDedicatedT3485Locked(ue, proc)
			}
			delete(ue.DedicatedBearers, ebi)
			plan.details = append(plan.details, fmt.Sprintf("dedicated(ebi=%d) deactivated locally", ebi))
		}
	}
	return plan
}

// executeUEReportedBearerSync deletes the sessions and dedicated bearers the
// plan marked. The caller must not hold the UE lock.
func (s *Server) executeUEReportedBearerSync(ue *uecontext.Context, plan ueReportedBearerSync, reason string, log *zap.Logger) {
	if len(plan.pdns) == 0 && len(plan.deleteCommands) == 0 && plan.keptDefault == 0 {
		return
	}
	log = log.With(zap.String("bearer_sync_reason", reason))
	if plan.keptDefault != 0 {
		log.Warn("s1ap: UE reports its primary or last PDN inactive; kept",
			zap.Uint8("default_ebi", plan.keptDefault))
	}
	s.sendDeleteBearerCommands(plan.deleteCommands, log)
	for _, ebi := range plan.pdns {
		log.Info("s1ap: PDN reported inactive by UE; deactivating locally", zap.Uint8("default_ebi", ebi))
		s.advancePDNDisconnectCleanup(ue, ebi, log)
	}
}

// syncUEReportedBearers plans and executes in one step.
func (s *Server) syncUEReportedBearers(ue *uecontext.Context, status *emm.EPSBearerContextStatus, reason string, log *zap.Logger) string {
	if status == nil {
		return "none"
	}
	ue.Lock()
	plan := s.planUEReportedBearerSyncLocked(ue, status, reason)
	ue.Unlock()
	s.executeUEReportedBearerSync(ue, plan, reason, log)
	return plan.summary()
}
