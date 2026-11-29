package s1ap

import (
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/uecontext"
)

// S11BearerCommander sends MME-initiated bearer commands on S11.
type S11BearerCommander interface {
	SendDeleteBearerCommand(cmd *gtpv2.DeleteBearerCommand) (uint32, error)
}

// deleteBearerCommandsLocked builds one Delete Bearer Command per S-GW
// session for the given dedicated bearers (MME-Initiated Dedicated Bearer
// Deactivation, TS 23.401 §5.4.4.2). A Delete Bearer Command may carry only
// dedicated bearers (TS 29.274 Table 7.2.17.1-1), so default bearers are
// returned in skipped, as are bearers that are unknown, already being
// deleted, or whose session cannot be resolved.
func (s *Server) deleteBearerCommandsLocked(ue *uecontext.Context, ebis []uint8, reason string) (cmds []*gtpv2.DeleteBearerCommand, skipped []uint8) {
	pending := make(map[uint8]bool)
	for _, tx := range ue.PendingBearerTransactions {
		if tx != nil && tx.Kind == bearerTxDelete {
			for ebi := range tx.Bearers {
				pending[ebi] = true
			}
		}
	}
	var dedicated []pathSwitchBearer
	for _, ebi := range ebis {
		bearer := ue.DedicatedBearers[ebi]
		if bearer == nil || pending[ebi] {
			skipped = append(skipped, ebi)
			continue
		}
		dedicated = append(dedicated, pathSwitchBearer{EBI: ebi})
	}
	if len(dedicated) == 0 {
		return nil, skipped
	}
	groups, unresolved := groupBearersBySessionLocked(ue, dedicated)
	skipped = append(skipped, unresolved...)

	plmn := s.buildPLMN()
	if plmn == [3]byte{} {
		plmn = ue.ECGIPLMN
	}
	for _, g := range groups {
		cmd := &gtpv2.DeleteBearerCommand{
			SGWAddress: g.SGWAddress,
			SGWC_TEID:  g.SGWC_TEID,
			MMEUEID:    ue.MMEUES1APID,
			Reason:     reason,
		}
		for _, b := range g.Bearers {
			cmd.Bearers = append(cmd.Bearers, gtpv2.DeleteBearerCommandBearer{EBI: b.EBI})
		}
		if ue.TAI != nil && ue.ECGIECI != 0 {
			cmd.IncludeULI = true
			cmd.ULIPLMN = plmn
			cmd.ULITAC = ue.TAI.TAC
			cmd.ULIECI = ue.ECGIECI
			cmd.IncludeULITimestamp = true
			cmd.ULITimestamp = uint32(time.Now().UTC().Unix()) + 2208988800
		}
		cmds = append(cmds, cmd)
	}
	return cmds, skipped
}

// sendDeleteBearerCommands sends the commands built by
// deleteBearerCommandsLocked. The S-GW/P-GW answers each with a Delete Bearer
// Request, handled by HandleDeleteBearerRequest, which deactivates the
// bearers towards the UE and the eNB.
func (s *Server) sendDeleteBearerCommands(cmds []*gtpv2.DeleteBearerCommand, log *zap.Logger) {
	if len(cmds) == 0 {
		return
	}
	commander, ok := s.s11.(S11BearerCommander)
	if !ok {
		log.Warn("s1ap: S11 client cannot send Delete Bearer Command")
		return
	}
	for _, cmd := range cmds {
		fields := []zap.Field{
			zap.String("sgw_addr", cmd.SGWAddress),
			zap.Uint32("sgw_s11_teid", cmd.SGWC_TEID),
			zap.Uint8s("ebis", cmd.EBIs()),
			zap.String("reason", cmd.Reason),
		}
		if _, err := commander.SendDeleteBearerCommand(cmd); err != nil {
			log.Warn("s1ap: Delete Bearer Command send failed", append(fields, zap.Error(err))...)
			continue
		}
		log.Info("s1ap: Delete Bearer Command sent", fields...)
	}
}

// HandleDeleteBearerFailureIndication implements
// s11.DeleteBearerFailureHandler. The bearers stay in the MME; a later
// P-GW-initiated deletion, PDN disconnection or detach removes them.
func (s *Server) HandleDeleteBearerFailureIndication(peer string, mmeUEID uint32, ebis []uint8, fi *gtpv2.DeleteBearerFailureIndication) {
	failed := make([]uint8, 0, len(fi.Bearers))
	for _, b := range fi.Bearers {
		failed = append(failed, b.EBI)
	}
	fields := []zap.Field{
		zap.String("peer", peer),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("seq", fi.SeqNum),
		zap.Uint8("cause", fi.Cause),
		zap.String("cause_name", gtpv2.CauseName(fi.Cause)),
		zap.Uint8s("command_ebis", ebis),
		zap.Uint8s("failed_ebis", failed),
	}
	if ue, ok := s.ueManager.GetByMMEID(mmeUEID); ok && mmeUEID != 0 {
		ue.Lock()
		fields = append(fields, zap.String("imsi", ue.IMSI))
		ue.Unlock()
	}
	s.log.Warn("s1ap: Delete Bearer Command failed; bearers kept until the network deletes them", fields...)
}
