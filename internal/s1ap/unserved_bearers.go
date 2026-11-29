package s1ap

import (
	"sort"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// unservedBearerPlan says how to tear down bearers that lost service, e.g.
// not admitted at a handover target or not switched by the S-GW.
type unservedBearerPlan struct {
	// disconnectPDNs are default EBIs of secondary PDN connections to release
	// with MME-requested PDN disconnection (TS 23.401 §5.10.3); their
	// dedicated bearers go with them.
	disconnectPDNs []uint8
	// deleteCommands deactivate the remaining dedicated bearers
	// (MME-initiated dedicated bearer deactivation, TS 23.401 §5.4.4.2).
	deleteCommands []*gtpv2.DeleteBearerCommand
	// primaryLost is set when the primary PDN's default bearer is among them.
	// It cannot be disconnected on its own (the UE-level session state belongs
	// to it and it may be the last PDN connection), so the UE is detached by
	// the network with "re-attach required".
	primaryLost bool
	// skipped are bearers left alone (unknown, already being deleted, or
	// without an S11 session for a Delete Bearer Command).
	skipped []uint8
}

func (p unservedBearerPlan) empty() bool {
	return len(p.disconnectPDNs) == 0 && len(p.deleteCommands) == 0 && !p.primaryLost && len(p.skipped) == 0
}

// planUnservedBearersLocked classifies ebis into PDN disconnections and
// Delete Bearer Commands.
func (s *Server) planUnservedBearersLocked(ue *uecontext.Context, ebis []uint8, reason string) unservedBearerPlan {
	var plan unservedBearerPlan
	uniq := make(map[uint8]bool, len(ebis))
	ordered := make([]uint8, 0, len(ebis))
	for _, ebi := range ebis {
		if ebi != 0 && !uniq[ebi] {
			uniq[ebi] = true
			ordered = append(ordered, ebi)
		}
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })

	pdnByDefault := make(map[uint8]*uecontext.PDNContext, len(ue.PDNs))
	for _, pdn := range ue.PDNs {
		if pdn != nil && pdn.DefaultEBI != 0 {
			pdnByDefault[pdn.DefaultEBI] = pdn
		}
	}
	disconnecting := make(map[uint8]bool)
	var dedicated []uint8
	for _, ebi := range ordered {
		if ebi == ue.DefaultEBI {
			plan.primaryLost = true
			continue
		}
		if pdn := pdnByDefault[ebi]; pdn != nil {
			if pdnDisconnectInProgress(pdn) {
				plan.skipped = append(plan.skipped, ebi)
				continue
			}
			plan.disconnectPDNs = append(plan.disconnectPDNs, ebi)
			disconnecting[ebi] = true
			continue
		}
		dedicated = append(dedicated, ebi)
	}
	remaining := dedicated[:0]
	for _, ebi := range dedicated {
		if b := ue.DedicatedBearers[ebi]; b != nil && disconnecting[b.LinkedEBI] {
			continue // released with its PDN connection
		}
		remaining = append(remaining, ebi)
	}
	cmds, skipped := s.deleteBearerCommandsLocked(ue, remaining, reason)
	plan.deleteCommands = cmds
	plan.skipped = append(plan.skipped, skipped...)
	return plan
}

// executeUnservedBearerPlan sends what planUnservedBearersLocked decided.
// The caller must not hold the UE lock.
func (s *Server) executeUnservedBearerPlan(ue *uecontext.Context, plan unservedBearerPlan, reason string, log *zap.Logger) {
	if plan.empty() {
		return
	}
	log = log.With(zap.String("unserved_reason", reason))
	if plan.primaryLost {
		// The detach deletes every PDN session; the rest of the plan is moot.
		if s.detachUEByNetwork(ue, reason+"_primary_lost", log) {
			return
		}
		log.Warn("s1ap: primary PDN default bearer lost service; UE not detachable now, left as is")
	}
	if len(plan.skipped) > 0 {
		log.Warn("s1ap: unserved bearers left without a radio bearer", zap.Uint8s("ebis", plan.skipped))
	}
	s.sendDeleteBearerCommands(plan.deleteCommands, log)
	for _, ebi := range plan.disconnectPDNs {
		s.disconnectPDNByNetwork(ue, ebi, reason, log)
	}
}

// disconnectPDNByNetwork releases a secondary PDN connection on the MME's
// initiative (TS 23.401 §5.10.3): the UE is sent Deactivate EPS Bearer
// Context Request for the default bearer, the PDN's E-RABs are released and
// its session is deleted, without waiting for the UE (a later Deactivate
// Accept is absorbed). The primary PDN is never disconnected here.
func (s *Server) disconnectPDNByNetwork(ue *uecontext.Context, linkedEBI uint8, reason string, log *zap.Logger) bool {
	return s.disconnectPDNByNetworkWithCause(ue, linkedEBI, esm.ESMCauseRegularDeactivation, reason, log)
}

// disconnectPDNByNetworkWithCause is disconnectPDNByNetwork with an explicit
// ESM cause, e.g. #39 "reactivation requested" when the UE should
// re-establish the PDN connection straight away.
func (s *Server) disconnectPDNByNetworkWithCause(ue *uecontext.Context, linkedEBI uint8, esmCause uint8, reason string, log *zap.Logger) bool {
	ue.Lock()
	if linkedEBI == 0 || linkedEBI == ue.DefaultEBI {
		ue.Unlock()
		return false
	}
	var pdn *uecontext.PDNContext
	for _, p := range ue.PDNs {
		if p != nil && p.DefaultEBI == linkedEBI {
			pdn = p
			break
		}
	}
	if pdn == nil || pdnDisconnectInProgress(pdn) {
		ue.Unlock()
		return false
	}
	pdn.DisconnectRequested = true
	pdn.DisconnectByNetwork = true
	pdn.DisconnectNASAccepted = true // cleanup does not wait for the UE
	pdn.DisconnectPTI = 0
	pdn.State = "pdn-disconnect-deactivate-sent"
	apn := pdn.APN
	ue.Unlock()

	log.Warn("s1ap: MME-requested PDN disconnection",
		zap.String("apn", apn),
		zap.Uint8("default_ebi", linkedEBI),
		zap.String("esm_cause", esm.CauseName(esmCause)),
		zap.String("reason", reason))
	plain := esm.EncodeDeactivateEPSBearerContextRequest(linkedEBI, 0, esmCause)
	if err := s.sendProtectedNAS(ue, plain, "Deactivate EPS Bearer Context Request"); err != nil {
		// The UE learns of it from the EPS bearer context status at its next
		// TAU; the network side is released either way.
		log.Warn("s1ap: PDN disconnection: Deactivate EPS Bearer Context Request not sent",
			zap.String("apn", apn), zap.Error(err))
	}
	s.advancePDNDisconnectCleanup(ue, linkedEBI, log)
	return true
}
