package s1ap

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

// handleHandoverRequired handles an S1AP Handover Required from the source eNB.
// This is step 1 of the intra-MME S1 handover (TS 23.401 §5.5.1.2).
func (s *Server) handleHandoverRequired(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	var mmeUEID uint32
	var enbUEID uint32
	var causeBytes []byte
	var targetIDBytes []byte
	var srcToTgtBytes []byte

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			enbUEID, _ = ies.DecodeENBUEApID(ie.Value)
		case pdu.IECause:
			causeBytes = ie.Value
		case pdu.IETargetID:
			targetIDBytes = ie.Value
		case pdu.IESourceToTargetTransparentContainer:
			srcToTgtBytes = ie.Value
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "HandoverRequired"),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
	)

	metrics.HandoverTotal.WithLabelValues("preparation", "attempt").Inc()

	// Source-ToTarget-TransparentContainer is mandatory with criticality
	// reject (TS 36.413 §9.1.5.1); a missing one rejects the procedure
	// (§10.3.5) rather than forwarding an empty container to the target.
	if len(srcToTgtBytes) == 0 {
		log.Warn("s1ap: HandoverRequired: missing Source-ToTarget-TransparentContainer")
		metrics.HandoverTotal.WithLabelValues("preparation", "failure").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupProtocol, ies.CauseProtocolSemanticError))
		return
	}

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		log.Warn("s1ap: HandoverRequired: UE not found")
		metrics.HandoverTotal.WithLabelValues("preparation", "ue_not_found").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}

	ue.Lock()
	emmState := ue.EMMState
	ecmState := ue.ECMState
	sgwcTEID := ue.SGWC_TEID
	defaultEBI := ue.DefaultEBI
	srcENBAddr := ue.ENBGlobalID
	srcENBS1APID := ue.ENBS1APID
	hoState := ue.HOState
	nh := append([]byte(nil), ue.NH...)
	ncc := ue.NCC
	// Every established bearer is offered to the target: each PDN's default
	// bearer and its dedicated bearers, with their own QoS and S-GW S1-U
	// endpoint (the same selection Service Request uses for Initial Context
	// Setup).
	hoBearers, hoBearerErr := retainedResumeBearersLocked(ue, true)
	ueNetCap := ue.UENetworkCapability
	intAlg := ue.IntAlg
	encAlg := ue.EncAlg
	apn := ue.APN
	apnCfg, haveAPNCfg := subscriberAPNConfigForResumeLocked(ue, ue.APN)
	accessRestriction := ue.AccessRestrictionData
	servingTAI := ue.TAI
	ue.Unlock()

	if emmState != emm.StateRegistered {
		log.Warn("s1ap: HandoverRequired: UE not EMM-REGISTERED", zap.Stringer("emm_state", emmState))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if ecmState != emm.ECMConnected {
		log.Warn("s1ap: HandoverRequired: UE not ECM-CONNECTED")
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if sgwcTEID == 0 || defaultEBI == 0 {
		log.Warn("s1ap: HandoverRequired: no active bearer")
		metrics.HandoverTotal.WithLabelValues("preparation", "no_bearer").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if srcENBAddr != remoteAddr {
		log.Warn("s1ap: HandoverRequired: remote addr does not match UE source eNB",
			zap.String("ue_enb_addr", srcENBAddr))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if hoState != uecontext.HOStateNone {
		log.Warn("s1ap: HandoverRequired: UE already in handover", zap.Uint8("ho_state", uint8(hoState)))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	effectiveAMBR := s.logEffectiveUEAMBR(ue, "handover-request")
	if effectiveAMBR.Downlink == 0 || effectiveAMBR.Uplink == 0 {
		log.Warn("s1ap: HandoverRequired: missing UE AMBR",
			zap.Uint64("ue_ambr_down", effectiveAMBR.Downlink),
			zap.Uint64("ue_ambr_up", effectiveAMBR.Uplink))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if !haveAPNCfg {
		log.Warn("s1ap: HandoverRequired: missing subscriber APN policy",
			zap.String("apn", apn))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if missing := validateSubscriberAPNPolicy(&apnCfg); len(missing) != 0 {
		log.Warn("s1ap: HandoverRequired: incomplete subscriber APN policy",
			zap.String("apn", apn),
			zap.Strings("missing_fields", missing))
		metrics.HandoverTotal.WithLabelValues("preparation", "wrong_state").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	if hoBearerErr != nil || !hoBearersIncludeEBI(hoBearers, defaultEBI) {
		log.Warn("s1ap: HandoverRequired: cannot build handover E-RAB list",
			zap.Int("bearer_count", len(hoBearers)),
			zap.Uint8("default_ebi", defaultEBI),
			zap.Error(hoBearerErr))
		metrics.HandoverTotal.WithLabelValues("preparation", "no_bearer").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}
	erabListValue, err := encodeHOERABList(hoBearers)
	if err != nil {
		log.Warn("s1ap: HandoverRequired: handover E-RAB list encode failed", zap.Error(err))
		metrics.HandoverTotal.WithLabelValues("preparation", "no_bearer").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		return
	}

	targetGlobalID, err := decodeTargetID(targetIDBytes)
	if err != nil {
		log.Warn("s1ap: HandoverRequired: TargetID decode failed", zap.Error(err))
		metrics.HandoverTotal.WithLabelValues("preparation", "no_target_enb").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownTargetID))
		return
	}

	targetAddr, found := s.findENBByGlobalID(targetGlobalID)
	if !found {
		log.Warn("s1ap: HandoverRequired: target eNB not found",
			zap.String("target_global_enb_id", targetGlobalID.Serialise()))
		metrics.HandoverTotal.WithLabelValues("preparation", "no_target_enb").Inc()
		s.sendHandoverPrepFailure(remoteAddr, mmeUEID, enbUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnknownTargetID))
		return
	}

	requestedEBIs := make([]uint8, 0, len(hoBearers))
	for _, b := range hoBearers {
		requestedEBIs = append(requestedEBIs, b.EBI)
	}
	log = log.With(zap.String("target_addr", targetAddr), zap.Uint8s("erab_ids", requestedEBIs))
	log.Info("s1ap: HandoverRequired: sending Handover Request to target")

	ue.Lock()
	ue.HOState = uecontext.HOStatePreparing
	ue.HOSrcENBAddr = srcENBAddr
	ue.HOSrcENBS1APID = srcENBS1APID
	ue.HOTargetENBAddr = targetAddr
	ue.HOSrcToTgtContainer = srcToTgtBytes
	ue.ClearHOBearerState()
	ue.HORequestedEBIs = requestedEBIs
	ue.StartTimer("T_HO_PREP", 2*time.Second, func() {
		s.handoverPrepTimeout(mmeUEID, enbUEID)
	})
	ue.Unlock()

	s.sendHandoverRequest(targetAddr, mmeUEID, erabListValue, effectiveAMBR.Downlink, effectiveAMBR.Uplink, nh, ncc, causeBytes, srcToTgtBytes, ueNetCap, intAlg, encAlg, accessRestriction, servingTAI)
}

// handleHandoverRequestAck handles S1AP Handover Request Acknowledge from the target eNB.
// This is step 3 — complete preparation phase, send Handover Command to source.
func (s *Server) handleHandoverRequestAck(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	var mmeUEID uint32
	var tgtENBUEID uint32
	var admittedListBytes []byte
	var tgtToSrcBytes []byte

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			tgtENBUEID, _ = ies.DecodeENBUEApID(ie.Value)
		case pdu.IEERABAdmittedList:
			admittedListBytes = ie.Value
		case pdu.IETargetToSourceTransparentContainer:
			tgtToSrcBytes = ie.Value
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "HandoverRequestAck"),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("tgt_enb_ue_id", tgtENBUEID),
	)

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		log.Warn("s1ap: HandoverRequestAck: UE not found")
		return
	}

	ue.Lock()
	hoState := ue.HOState
	tgtAddr := ue.HOTargetENBAddr
	srcAddr := ue.HOSrcENBAddr
	srcENBUEID := ue.HOSrcENBS1APID
	ue.Unlock()

	if hoState != uecontext.HOStatePreparing {
		log.Warn("s1ap: HandoverRequestAck: UE not in HOStatePreparing", zap.Uint8("ho_state", uint8(hoState)))
		return
	}
	if remoteAddr != tgtAddr {
		log.Warn("s1ap: HandoverRequestAck: unexpected sender",
			zap.String("expected", tgtAddr))
		return
	}

	failPreparation := func() {
		metrics.HandoverTotal.WithLabelValues("preparation", "failure").Inc()
		ue.Lock()
		ue.StopTimer("T_HO_PREP")
		ue.HOState = uecontext.HOStateNone
		ue.HOSrcENBAddr = ""
		ue.HOSrcENBS1APID = 0
		ue.HOTargetENBAddr = ""
		ue.HOSrcToTgtContainer = nil
		ue.ClearHOBearerState()
		ue.Unlock()
		s.sendHandoverPrepFailure(srcAddr, mmeUEID, srcENBUEID,
			ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
		// The target already allocated resources for this UE; release them.
		if tgtENBUEID != 0 {
			s.sendUEContextReleaseCommandCause(tgtAddr, mmeUEID, tgtENBUEID,
				ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified)
		}
	}

	// Target-ToSource-TransparentContainer is mandatory with criticality
	// reject; a response missing it ends the procedure unsuccessfully
	// (TS 36.413 §10.3.5) instead of sending the source an empty container.
	if len(tgtToSrcBytes) == 0 {
		log.Warn("s1ap: HandoverRequestAck: missing Target-ToSource-TransparentContainer")
		failPreparation()
		return
	}

	admitted, err := decodeERABAdmittedListAll(admittedListBytes)
	if err != nil {
		log.Warn("s1ap: HandoverRequestAck: E-RABAdmittedList decode failed", zap.Error(err))
		failPreparation()
		return
	}

	ue.Lock()
	requested := append([]uint8(nil), ue.HORequestedEBIs...)
	defaultEBI := ue.DefaultEBI
	ue.Unlock()
	notAdmitted, primary, admitErr := classifyHOAdmittedBearers(requested, admitted, defaultEBI)
	if admitErr != nil {
		log.Warn("s1ap: HandoverRequestAck: unusable E-RAB admission", zap.Error(admitErr))
		failPreparation()
		return
	}

	admittedEBIs := make([]uint8, 0, len(admitted))
	for _, b := range admitted {
		admittedEBIs = append(admittedEBIs, b.EBI)
	}
	log.Info("s1ap: HandoverRequestAck: sending Handover Command",
		zap.Uint8s("admitted_erab_ids", admittedEBIs),
		zap.Uint8s("not_admitted_erab_ids", notAdmitted),
		zap.Uint8("default_ebi", primary.EBI),
		zap.Uint32("tgt_teid", primary.ENBU_TEID), zap.Stringer("tgt_ip", primary.ENBU_IP))

	ue.Lock()
	ue.StopTimer("T_HO_PREP")
	ue.HOTargetENBUEID = tgtENBUEID
	// Primary default bearer endpoint, used by Handover Notify's MBR.
	ue.HOTargetENBU_TEID = primary.ENBU_TEID
	ue.HOTargetENBU_IP = append(net.IP(nil), primary.ENBU_IP...)
	ue.HOAdmittedBearers = admitted
	ue.HONotAdmittedEBIs = notAdmitted
	ue.HOState = uecontext.HOStateExecuting
	ue.StartTimer("T_HO_EXEC", 10*time.Second, func() {
		s.handoverExecTimeout(mmeUEID, tgtAddr, tgtENBUEID)
	})
	ue.Unlock()

	metrics.HandoverTotal.WithLabelValues("preparation", "success").Inc()
	s.sendHandoverCommand(srcAddr, mmeUEID, srcENBUEID, tgtToSrcBytes, notAdmitted)
}

// handleHandoverRequestFailure handles S1AP Handover Request Failure (target rejected).
func (s *Server) handleHandoverRequestFailure(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	var mmeUEID uint32

	for _, ie := range ieList {
		if ie.ID == pdu.IEMMEUES1APID {
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "HandoverRequestFailure"),
		zap.Uint32("mme_ue_id", mmeUEID),
	)

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		log.Warn("s1ap: HandoverRequestFailure: UE not found")
		return
	}

	ue.Lock()
	hoState := ue.HOState
	tgtAddr := ue.HOTargetENBAddr
	srcAddr := ue.HOSrcENBAddr
	srcENBUEID := ue.HOSrcENBS1APID
	ue.Unlock()

	if hoState != uecontext.HOStatePreparing {
		log.Warn("s1ap: HandoverRequestFailure: UE not in HOStatePreparing")
		return
	}
	if remoteAddr != tgtAddr {
		log.Warn("s1ap: HandoverRequestFailure: unexpected sender")
		return
	}

	log.Info("s1ap: HandoverRequestFailure: sending Prep Failure to source")
	metrics.HandoverTotal.WithLabelValues("preparation", "failure").Inc()

	ue.Lock()
	ue.StopTimer("T_HO_PREP")
	ue.HOState = uecontext.HOStateNone
	ue.HOSrcENBAddr = ""
	ue.HOSrcENBS1APID = 0
	ue.HOTargetENBAddr = ""
	ue.HOSrcToTgtContainer = nil
	ue.ClearHOBearerState()
	ue.Unlock()

	s.sendHandoverPrepFailure(srcAddr, mmeUEID, srcENBUEID,
		ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkHOCancelled))
}

// handleHandoverCancel handles S1AP Handover Cancel from the source eNB
// (TS 23.401 §5.5.1.2.4). The source eNB can cancel at any point between
// sending Handover Required and the UE completing the move, i.e. while the
// UE context is in HOStatePreparing or HOStateExecuting. The MME tears down
// whatever it has set up so far (releasing the target eNB's UE context if a
// Handover Request was already sent) and acknowledges the cancellation.
func (s *Server) handleHandoverCancel(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	var mmeUEID uint32
	var enbUEID uint32
	var causeBytes []byte

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			enbUEID, _ = ies.DecodeENBUEApID(ie.Value)
		case pdu.IECause:
			causeBytes = ie.Value
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "HandoverCancel"),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("enb_ue_id", enbUEID),
	)

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		log.Warn("s1ap: HandoverCancel: UE not found")
		return
	}

	ue.Lock()
	hoState := ue.HOState
	srcAddr := ue.HOSrcENBAddr
	tgtAddr := ue.HOTargetENBAddr
	tgtENBUEID := ue.HOTargetENBUEID
	ue.Unlock()

	if hoState != uecontext.HOStatePreparing && hoState != uecontext.HOStateExecuting {
		log.Warn("s1ap: HandoverCancel: UE not in an active handover", zap.Uint8("ho_state", uint8(hoState)))
		return
	}
	if remoteAddr != srcAddr {
		log.Warn("s1ap: HandoverCancel: unexpected sender", zap.String("ue_src_enb_addr", srcAddr))
		return
	}

	log.Info("s1ap: HandoverCancel: tearing down handover", zap.String("cause_hex", fmt.Sprintf("%x", causeBytes)))
	metrics.HandoverTotal.WithLabelValues("preparation", "cancelled").Inc()

	ue.Lock()
	ue.StopTimer("T_HO_PREP")
	ue.StopTimer("T_HO_EXEC")
	ue.HOState = uecontext.HOStateNone
	ue.HOSrcENBAddr = ""
	ue.HOSrcENBS1APID = 0
	ue.HOTargetENBAddr = ""
	ue.HOTargetENBUEID = 0
	ue.HOTargetENBU_TEID = 0
	ue.HOTargetENBU_IP = nil
	ue.ClearHOBearerState()
	ue.HOSrcToTgtContainer = nil
	ue.Unlock()

	if tgtAddr != "" {
		s.sendUEContextReleaseCommandCause(tgtAddr, mmeUEID, tgtENBUEID,
			ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkHOCancelled)
	}

	s.sendHandoverCancelAcknowledge(remoteAddr, mmeUEID, enbUEID)
}

// sendHandoverCancelAcknowledge sends S1AP Handover Cancel Acknowledge to the source eNB.
func (s *Server) sendHandoverCancelAcknowledge(enbAddr string, mmeUEID, enbUEID uint32) {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(enbUEID)},
	}
	msg := pdu.BuildSuccessfulOutcome(pdu.ProcHandoverCancel, aper.CriticalityIgnore, ieList)
	s.sendToAddr(enbAddr, msg)
	metrics.S1APMessagesTotal.WithLabelValues("HandoverCancelAcknowledge", "outbound", "sent").Inc()
}

// handleENBStatusTransfer handles S1AP eNB Status Transfer from the source
// eNB (TS 23.401 §5.5.1.2.2 step 10, TS 36.413 §9.1.5.13). It carries the
// PDCP/HFN status for E-RABs needing PDCP status preservation as an opaque,
// eNB-generated transparent container — the MME never parses it, only
// relays it to the target eNB as MME Status Transfer. The source eNB may
// omit sending this entirely if no E-RAB needs PDCP status preservation,
// so its absence is normal, not an error.
func (s *Server) handleENBStatusTransfer(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	var mmeUEID uint32
	var container []byte

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBStatusTransferTransparentContainer:
			container = ie.Value
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "ENBStatusTransfer"),
		zap.Uint32("mme_ue_id", mmeUEID),
	)

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		log.Warn("s1ap: ENBStatusTransfer: UE not found")
		return
	}

	ue.Lock()
	srcAddr := ue.HOSrcENBAddr
	tgtAddr := ue.HOTargetENBAddr
	tgtENBUEID := ue.HOTargetENBUEID
	ue.Unlock()

	if remoteAddr != srcAddr {
		log.Warn("s1ap: ENBStatusTransfer: unexpected sender", zap.String("ue_src_enb_addr", srcAddr))
		return
	}
	if tgtAddr == "" {
		log.Warn("s1ap: ENBStatusTransfer: no target eNB known for this UE")
		return
	}

	log.Info("s1ap: ENBStatusTransfer: relaying to target as MMEStatusTransfer")
	s.sendMMEStatusTransfer(tgtAddr, mmeUEID, tgtENBUEID, container)
}

// sendMMEStatusTransfer sends S1AP MME Status Transfer to the target eNB,
// relaying the PDCP/HFN transparent container received from the source eNB
// unmodified.
func (s *Server) sendMMEStatusTransfer(enbAddr string, mmeUEID, enbUEID uint32, container []byte) {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IEENBStatusTransferTransparentContainer, Criticality: aper.CriticalityReject, Value: container},
	}
	msg := pdu.BuildInitiatingMessage(pdu.ProcMMEStatusTransfer, aper.CriticalityReject, ieList)
	s.sendToAddr(enbAddr, msg)
	metrics.S1APMessagesTotal.WithLabelValues("MMEStatusTransfer", "outbound", "sent").Inc()
}

// handleHandoverNotify handles S1AP Handover Notify from the target eNB.
// The UE has arrived at the target. Commit the S11 path update and release the source.
func (s *Server) handleHandoverNotify(remoteAddr string, p *pdu.PDU, ieList []pdu.ProtocolIE) {
	var mmeUEID uint32
	var tgtENBUEID uint32

	for _, ie := range ieList {
		switch ie.ID {
		case pdu.IEMMEUES1APID:
			mmeUEID, _ = ies.DecodeMMEUEApID(ie.Value)
		case pdu.IEENBS1APID:
			tgtENBUEID, _ = ies.DecodeENBUEApID(ie.Value)
		}
	}

	log := s.log.With(
		zap.String("remote", remoteAddr),
		zap.String("procedure", "HandoverNotify"),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("tgt_enb_ue_id", tgtENBUEID),
	)

	metrics.HandoverTotal.WithLabelValues("execution", "attempt").Inc()
	tai, ecgi := decodeTargetLocation(ieList, log)

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		log.Warn("s1ap: HandoverNotify: UE not found")
		metrics.HandoverTotal.WithLabelValues("execution", "ue_not_found").Inc()
		return
	}

	ue.Lock()
	hoState := ue.HOState
	tgtAddr := ue.HOTargetENBAddr
	ue.Unlock()

	if hoState != uecontext.HOStateExecuting {
		log.Warn("s1ap: HandoverNotify: UE not in HOStateExecuting", zap.Uint8("ho_state", uint8(hoState)))
		return
	}
	if remoteAddr != tgtAddr {
		log.Warn("s1ap: HandoverNotify: unexpected sender", zap.String("expected", tgtAddr))
		return
	}

	// The UE is on the target eNB: commit the S1 binding now (TS 23.401
	// §5.5.1.2.2 step 15) and switch every admitted bearer's downlink on S11.
	ue.Lock()
	if ue.HOState != uecontext.HOStateExecuting || ue.HOTargetENBAddr != remoteAddr {
		ue.Unlock()
		log.Warn("s1ap: HandoverNotify: handover state changed concurrently")
		return
	}
	ue.StopTimer("T_HO_EXEC")
	srcAddr := ue.HOSrcENBAddr
	srcENBUEID := ue.HOSrcENBS1APID
	switched := handoverNotifyBearersLocked(ue)
	notAdmitted := append([]uint8(nil), ue.HONotAdmittedEBIs...)
	mbrReqs, unresolved := groupBearersBySessionLocked(ue, switched)

	ue.ENBS1APID = tgtENBUEID
	ue.ENBGlobalID = tgtAddr
	s.applyS1APLocationToUELocked(ue, tai, ecgi)
	applyPathSwitchBearersLocked(ue, switched)
	markHONotAdmittedBearersLocked(ue, notAdmitted)
	ue.HOState = uecontext.HOStateNone
	ue.HOSrcENBAddr = ""
	ue.HOSrcENBS1APID = 0
	ue.HOTargetENBAddr = ""
	ue.HOTargetENBUEID = 0
	ue.HOTargetENBU_TEID = 0
	ue.HOTargetENBU_IP = nil
	ue.ClearHOBearerState()
	ue.HOSrcToTgtContainer = nil
	ue.SetECMState(emm.ECMConnected)

	// Advance NH/NCC for the next handover (TS 33.401 §7.2.8).
	if len(ue.NH) == 32 {
		if nextNH, nhErr := security.DeriveNH(ue.KASME, ue.NH); nhErr == nil {
			ue.NH = nextNH
			ue.NCC = (ue.NCC + 1) % 8
		}
	}
	ue.Unlock()

	switchedEBIs := make([]uint8, 0, len(switched))
	for _, b := range switched {
		switchedEBIs = append(switchedEBIs, b.EBI)
	}
	log = log.With(zap.Uint8s("switched_erab_ids", switchedEBIs), zap.Int("session_count", len(mbrReqs)))
	if len(notAdmitted) > 0 {
		log.Warn("s1ap: HandoverNotify: E-RABs not admitted by target; releasing them after the path switch",
			zap.Uint8s("not_admitted_erab_ids", notAdmitted))
	}
	if len(unresolved) > 0 {
		log.Warn("s1ap: HandoverNotify: no S11 session for admitted E-RABs; downlink not switched",
			zap.Uint8s("erab_ids", unresolved))
	}
	log.Info("s1ap: HandoverNotify: sending Modify Bearer Requests")

	// Release the source only once the S-GW has switched (or failed to switch)
	// every session, so downlink data still reaching the source can be
	// forwarded until then.
	s.sendSessionMBRs(mmeUEID, "honotify", mbrReqs, hoNotifyMBRTimeout, func(results []sessionMBRResult) {
		s.finishHandoverNotify(ue, mmeUEID, srcAddr, srcENBUEID, results, len(unresolved), log)
		s.releaseHandoverUnservedBearers(ue, mmeUEID, notAdmitted, unresolved, results, log)
	})
}

// hoNotifyMBRTimeout bounds the wait for all Modify Bearer Responses after
// Handover Notify. The S11 client has no MBR response timeout of its own.
var hoNotifyMBRTimeout = 5 * time.Second

// finishHandoverNotify runs once every session MBR has an outcome. The UE is
// on the target either way; failed sessions are reported only.
func (s *Server) finishHandoverNotify(ue *uecontext.Context, mmeUEID uint32, srcAddr string, srcENBUEID uint32, results []sessionMBRResult, unresolved int, log *zap.Logger) {
	failed := unresolved
	for _, r := range results {
		fields := []zap.Field{
			zap.String("sgw_addr", r.SGWAddress),
			zap.Uint32("sgw_s11_teid", r.SGWC_TEID),
			zap.Uint8s("ebis", r.EBIs),
		}
		if r.Err == nil {
			log.Info("s1ap: HandoverNotify: session Modify Bearer accepted", fields...)
			continue
		}
		failed++
		log.Warn("s1ap: HandoverNotify: session Modify Bearer failed; downlink still points at the source",
			append(fields, zap.Error(r.Err))...)
	}
	if failed > 0 {
		metrics.HandoverTotal.WithLabelValues("execution", "s11_error").Inc()
	} else {
		metrics.HandoverTotal.WithLabelValues("execution", "success").Inc()
	}
	log.Info("s1ap: HandoverNotify: releasing source eNB",
		zap.String("src_addr", srcAddr),
		zap.Int("failed_sessions", failed),
		zap.Int("total_sessions", len(results)))

	s.sendUEContextReleaseCommandCause(srcAddr, mmeUEID, srcENBUEID,
		ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkSuccessfulHandover)

	if current, ok := s.ueManager.GetByMMEID(mmeUEID); ok && current == ue {
		s.persistUERecoverySnapshot(ue, models.RecoveryStateActiveSnapshot, "ESTABLISHED")
	}
}

// releaseHandoverUnservedBearers tears down what the handover could not
// serve: bearers the target did not admit, and every bearer of a session the
// S-GW did not switch (failed Modify Bearer, or no S11 session). The source
// eNB has been released by now, so those bearers carry no traffic.
func (s *Server) releaseHandoverUnservedBearers(ue *uecontext.Context, mmeUEID uint32, notAdmitted, unresolved []uint8, results []sessionMBRResult, log *zap.Logger) {
	if current, ok := s.ueManager.GetByMMEID(mmeUEID); !ok || current != ue {
		return
	}
	ebis := append(append([]uint8(nil), notAdmitted...), unresolved...)
	for _, r := range results {
		if r.Err != nil {
			ebis = append(ebis, r.EBIs...)
		}
	}
	if len(ebis) == 0 {
		return
	}
	ue.Lock()
	plan := s.planUnservedBearersLocked(ue, ebis, "s1_ho_unserved")
	ue.Unlock()
	s.executeUnservedBearerPlan(ue, plan, "s1_ho_unserved", log)
}

// handoverNotifyBearersLocked returns the admitted E-RABs with their target
// eNB S1-U endpoints. A context without per-E-RAB admission state falls back
// to the primary default bearer endpoint.
func handoverNotifyBearersLocked(ue *uecontext.Context) []pathSwitchBearer {
	out := make([]pathSwitchBearer, 0, len(ue.HOAdmittedBearers))
	for _, b := range ue.HOAdmittedBearers {
		out = append(out, pathSwitchBearer{EBI: b.EBI, TEID: b.ENBU_TEID, IP: append(net.IP(nil), b.ENBU_IP...)})
	}
	if len(out) == 0 && ue.DefaultEBI != 0 && ue.HOTargetENBU_TEID != 0 {
		out = append(out, pathSwitchBearer{EBI: ue.DefaultEBI, TEID: ue.HOTargetENBU_TEID, IP: append(net.IP(nil), ue.HOTargetENBU_IP...)})
	}
	return out
}

// markHONotAdmittedBearersLocked records that bearers the target eNB did not
// admit have no radio bearer after the handover: their eNB S1-U endpoint is
// gone and they are excluded from S1-U path updates until re-established.
func markHONotAdmittedBearersLocked(ue *uecontext.Context, ebis []uint8) {
	for _, ebi := range ebis {
		for _, pdn := range ue.PDNs {
			if pdn != nil && pdn.DefaultEBI == ebi {
				pdn.ERABEstablished = false
				pdn.ENBU_TEID = 0
				pdn.ENBU_IP = nil
			}
		}
		for _, bearer := range ue.DedicatedBearers {
			if bearer != nil && bearer.AssignedEBI == ebi {
				bearer.ERABEstablished = false
				bearer.ENBS1UTEID = 0
				bearer.ENBS1UIP = nil
			}
		}
	}
}

// handoverPrepTimeout fires when T_HO_PREP expires. Sends Prep Failure to source and clears HO state.
func (s *Server) handoverPrepTimeout(mmeUEID, srcENBUEID uint32) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}

	ue.Lock()
	if ue.HOState != uecontext.HOStatePreparing {
		ue.Unlock()
		return
	}
	srcAddr := ue.HOSrcENBAddr
	ue.HOState = uecontext.HOStateNone
	ue.HOSrcENBAddr = ""
	ue.HOSrcENBS1APID = 0
	ue.HOTargetENBAddr = ""
	ue.HOSrcToTgtContainer = nil
	ue.ClearHOBearerState()
	ue.Unlock()

	s.log.Warn("s1ap: T_HO_PREP expired, sending Prep Failure",
		zap.Uint32("mme_ue_id", mmeUEID))
	metrics.HandoverTotal.WithLabelValues("preparation", "timeout").Inc()

	s.sendHandoverPrepFailure(srcAddr, mmeUEID, srcENBUEID,
		ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified))
}

// handoverExecTimeout fires when T_HO_EXEC expires. Releases the target eNB UE context.
func (s *Server) handoverExecTimeout(mmeUEID uint32, tgtAddr string, tgtENBUEID uint32) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}

	ue.Lock()
	if ue.HOState != uecontext.HOStateExecuting {
		ue.Unlock()
		return
	}
	ue.HOState = uecontext.HOStateNone
	ue.HOSrcENBAddr = ""
	ue.HOSrcENBS1APID = 0
	ue.HOTargetENBAddr = ""
	ue.HOTargetENBUEID = 0
	ue.HOTargetENBU_TEID = 0
	ue.HOTargetENBU_IP = nil
	ue.ClearHOBearerState()
	ue.HOSrcToTgtContainer = nil
	ue.Unlock()

	s.log.Warn("s1ap: T_HO_EXEC expired, releasing target eNB UE context",
		zap.Uint32("mme_ue_id", mmeUEID))
	metrics.HandoverTotal.WithLabelValues("execution", "timeout").Inc()

	s.sendUEContextReleaseCommandCause(tgtAddr, mmeUEID, tgtENBUEID,
		ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified)
}

// decodeTargetID decodes the TargetID IE value to a GlobalENBID.
//
// Wire format for TargeteNB-ID (intra-LTE):
//
//	Byte 0: ext(0,1b) + CHOICE index(2b, 0=targetENB-ID) + 5 padding bits
//	Byte 1: TargeteNB-ID SEQUENCE ext(0,1b) + iE-Extensions opt(0,1b) + 6 padding bits
//	Bytes 2+: Global-ENB-ID = PLMN(3B) + eNB-ID CHOICE + BIT STRING
func decodeTargetID(data []byte) (ies.GlobalENBID, error) {
	if len(data) < 2 {
		return ies.GlobalENBID{}, fmt.Errorf("s1ap: TargetID too short: %d bytes", len(data))
	}
	// Skip 2 preamble bytes; Global-ENB-ID starts at offset 2.
	return ies.DecodeGlobalENBID(data[2:])
}

// findENBByGlobalID searches s.enbs for an eNB whose GlobalENBID matches g.
// Returns the remote address (map key) if found.
func (s *Server) findENBByGlobalID(g ies.GlobalENBID) (string, bool) {
	target := g.Serialise()
	var foundAddr string
	s.enbs.Range(func(k, v any) bool {
		enb := v.(*ENBContext)
		if enb.GlobalENBID.Serialise() == target {
			foundAddr = k.(string)
			return false // stop iteration
		}
		return true
	})
	return foundAddr, foundAddr != ""
}

// decodeERABAdmittedList returns the first item of an E-RABAdmittedList.
func decodeERABAdmittedList(data []byte) (ebi uint8, teid uint32, ip net.IP, err error) {
	items, err := decodeERABAdmittedListAll(data)
	if err != nil {
		return 0, 0, nil, err
	}
	return items[0].EBI, items[0].ENBU_TEID, items[0].ENBU_IP, nil
}

// decodeERABAdmittedListAll parses every E-RABAdmittedItem (TS 36.413
// §9.1.5.5) of an E-RABAdmittedList IE value.
//
//	E-RABAdmittedItem ::= SEQUENCE {
//	  e-RAB-ID, transportLayerAddress, gTP-TEID,
//	  dL-transportLayerAddress OPTIONAL, dL-gTP-TEID OPTIONAL,
//	  uL-TransportLayerAddress OPTIONAL, uL-GTP-TEID OPTIONAL,
//	  iE-Extensions OPTIONAL, ... }
//
// Only the mandatory downlink S1-U endpoint is used; data forwarding tunnels
// are ignored.
func decodeERABAdmittedListAll(data []byte) ([]uecontext.HOTargetBearer, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("s1ap: E-RABAdmittedList: too short")
	}
	r := aper.NewBitReader(data)

	count, decErr := aper.DecodeConstrainedWholeNumber(r, 1, 256)
	if decErr != nil || count == 0 {
		return nil, fmt.Errorf("s1ap: E-RABAdmittedList: bad count")
	}
	r.AlignToByte()

	out := make([]uecontext.HOTargetBearer, 0, int(count))
	for i := 0; i < int(count); i++ {
		if _, decErr = aper.DecodeConstrainedWholeNumber(r, 0, 65535); decErr != nil {
			return nil, fmt.Errorf("s1ap: E-RABAdmittedList item %d: IE ID decode failed", i)
		}
		if _, decErr = aper.DecodeCriticality(r); decErr != nil {
			return nil, fmt.Errorf("s1ap: E-RABAdmittedList item %d: criticality decode failed", i)
		}
		itemBytes, decErr := aper.ReadOpenType(r)
		if decErr != nil {
			return nil, fmt.Errorf("s1ap: E-RABAdmittedList item %d: open type read failed", i)
		}
		item, decErr := decodeERABAdmittedItem(itemBytes)
		if decErr != nil {
			return nil, fmt.Errorf("s1ap: E-RABAdmittedList item %d: %w", i, decErr)
		}
		out = append(out, item)
	}
	return out, nil
}

func decodeERABAdmittedItem(itemBytes []byte) (uecontext.HOTargetBearer, error) {
	ir := aper.NewBitReader(itemBytes)
	// Preamble: extension bit + 5 optional-presence bits.
	for i := 0; i < 6; i++ {
		if _, err := ir.ReadBit(); err != nil {
			return uecontext.HOTargetBearer{}, fmt.Errorf("E-RABAdmittedItem: preamble bit %d: %w", i, err)
		}
	}

	// E-RAB-ID (0..15, 4 bits) — immediately after preamble bits, no alignment.
	erabID, err := aper.DecodeConstrainedWholeNumber(ir, 0, 15)
	if err != nil {
		return uecontext.HOTargetBearer{}, fmt.Errorf("E-RABAdmittedItem: E-RAB-ID: %w", err)
	}

	// transportLayerAddress BIT STRING (1..160,...).
	extBit, _ := ir.ReadBit()
	var addrBits int64
	if extBit == 0 {
		addrBits, _ = aper.DecodeConstrainedWholeNumber(ir, 1, 160)
	} else {
		addrBits, _ = aper.DecodeConstrainedWholeNumber(ir, 0, 65535)
	}
	ir.AlignToByte()
	numBytes := int((addrBits + 7) / 8)
	addrData, err := ir.ReadOctets(numBytes)
	if err != nil || numBytes < 4 {
		return uecontext.HOTargetBearer{}, fmt.Errorf("E-RABAdmittedItem: transport address: %w", err)
	}
	parsedIP := net.IP(append([]byte(nil), addrData[:4]...)).To4()

	// GTP-TEID OCTET STRING (SIZE 4) — fixed, no length prefix.
	ir.AlignToByte()
	teidBytes, err := ir.ReadOctets(4)
	if err != nil {
		return uecontext.HOTargetBearer{}, fmt.Errorf("E-RABAdmittedItem: GTP-TEID: %w", err)
	}

	return uecontext.HOTargetBearer{
		EBI:       uint8(erabID),
		ENBU_TEID: binary.BigEndian.Uint32(teidBytes),
		ENBU_IP:   parsedIP,
	}, nil
}

// classifyHOAdmittedBearers checks the target's admitted E-RABs against those
// offered and returns the offered-but-not-admitted EBIs plus the primary
// default bearer's admitted endpoint. The primary default bearer must be
// admitted: Handover Notify switches it on S11.
func classifyHOAdmittedBearers(requested []uint8, admitted []uecontext.HOTargetBearer, defaultEBI uint8) ([]uint8, uecontext.HOTargetBearer, error) {
	offered := make(map[uint8]struct{}, len(requested))
	for _, ebi := range requested {
		offered[ebi] = struct{}{}
	}
	seen := make(map[uint8]struct{}, len(admitted))
	var primary uecontext.HOTargetBearer
	havePrimary := false
	for _, b := range admitted {
		if _, ok := offered[b.EBI]; !ok {
			return nil, primary, fmt.Errorf("target admitted E-RAB %d that was not offered", b.EBI)
		}
		if _, dup := seen[b.EBI]; dup {
			return nil, primary, fmt.Errorf("target admitted E-RAB %d twice", b.EBI)
		}
		if b.ENBU_TEID == 0 || len(b.ENBU_IP) == 0 {
			return nil, primary, fmt.Errorf("target admitted E-RAB %d without an S1-U endpoint", b.EBI)
		}
		seen[b.EBI] = struct{}{}
		if b.EBI == defaultEBI {
			primary = b
			havePrimary = true
		}
	}
	if !havePrimary {
		return nil, primary, fmt.Errorf("target did not admit the default bearer E-RAB %d", defaultEBI)
	}
	var notAdmitted []uint8
	for _, ebi := range requested {
		if _, ok := seen[ebi]; !ok {
			notAdmitted = append(notAdmitted, ebi)
		}
	}
	return notAdmitted, primary, nil
}

func hoBearersIncludeEBI(bearers []BearerInfo, ebi uint8) bool {
	for _, b := range bearers {
		if b.EBI == ebi {
			return true
		}
	}
	return false
}

// encodeHOERABList encodes an E-RABToBeSetupListHOReq (IE 53) with one
// E-RABToBeSetupItemHOReq (IE 27) per bearer (TS 36.413 §9.1.5.4):
//
//	E-RABToBeSetupItemHOReq ::= SEQUENCE {
//	  e-RAB-ID, transportLayerAddress, gTP-TEID,
//	  e-RABlevelQosParameters,
//	  iE-Extensions OPTIONAL, ... }
//
// Data-Forwarding-Not-Possible is an extension IE, not a root field, so the
// preamble is the extension bit plus one optional-presence bit.
func encodeHOERABList(bearers []BearerInfo) ([]byte, error) {
	if len(bearers) == 0 {
		return nil, fmt.Errorf("s1ap: handover E-RAB list requires at least one bearer")
	}
	if len(bearers) > 256 {
		return nil, fmt.Errorf("s1ap: handover E-RAB list has %d bearers, max 256", len(bearers))
	}
	ow := aper.NewBitWriter()
	_ = aper.EncodeConstrainedWholeNumber(ow, int64(len(bearers)), 1, 256)
	ow.AlignToByte()
	for i := range bearers {
		itemBody, err := encodeHOERABItemBody(bearers[i])
		if err != nil {
			return nil, err
		}
		innerContainer := pdu.EncodeIEContainer([]pdu.ProtocolIE{
			{ID: pdu.IEERABToBeSetupItemHOReq, Criticality: aper.CriticalityReject, Value: itemBody},
		})
		if len(innerContainer) >= 2 {
			innerContainer = innerContainer[2:] // strip count prefix
		}
		ow.WriteOctets(innerContainer)
	}
	return ow.Bytes(), nil
}

func encodeHOERABItemBody(b BearerInfo) ([]byte, error) {
	if b.EBI > 15 {
		return nil, fmt.Errorf("s1ap: handover E-RAB ID %d out of range", b.EBI)
	}
	if b.QCI == 0 {
		return nil, fmt.Errorf("s1ap: handover E-RAB %d missing bearer QCI", b.EBI)
	}
	if b.ARPPriority == 0 {
		return nil, fmt.Errorf("s1ap: handover E-RAB %d missing bearer ARP priority", b.EBI)
	}
	if b.SGWU_TEID == 0 || len(b.SGWU_IP) < 4 {
		return nil, fmt.Errorf("s1ap: handover E-RAB %d missing S-GW S1-U endpoint", b.EBI)
	}
	gbrInfo, gbrPresent := deriveGBRQosInformation(b.QCI, b.BearerQoS)

	w := aper.NewBitWriter()
	w.WriteBit(0) // extension marker
	w.WriteBit(0) // iE-Extensions absent

	// E-RAB-ID (0..15, extensible)
	w.WriteBit(0)
	_ = aper.EncodeConstrainedWholeNumber(w, int64(b.EBI), 0, 15)

	// transportLayerAddress BIT STRING (SIZE 1..160, ...)
	w.WriteBit(0) // no extension
	_ = aper.EncodeConstrainedWholeNumber(w, 32, 1, 160)
	w.AlignToByte()
	w.WriteOctets(b.SGWU_IP[:4])

	// GTP-TEID OCTET STRING (SIZE 4)
	w.WriteOctet(byte(b.SGWU_TEID >> 24))
	w.WriteOctet(byte(b.SGWU_TEID >> 16))
	w.WriteOctet(byte(b.SGWU_TEID >> 8))
	w.WriteOctet(byte(b.SGWU_TEID))

	// E-RABLevelQoSParameters SEQUENCE
	w.WriteBit(0) // extension marker
	if gbrPresent {
		w.WriteBit(1)
	} else {
		w.WriteBit(0)
	}
	w.WriteBit(0) // iE-Extensions absent
	_ = aper.EncodeConstrainedWholeNumber(w, int64(b.QCI), 0, 255)
	// AllocationAndRetentionPriority SEQUENCE
	w.WriteBit(0) // extension marker
	w.WriteBit(0) // iE-Extensions absent
	_ = aper.EncodeConstrainedWholeNumber(w, int64(b.ARPPriority), 0, 15)
	if b.PreemptionCapability {
		_ = aper.EncodeConstrainedWholeNumber(w, 1, 0, 1)
	} else {
		_ = aper.EncodeConstrainedWholeNumber(w, 0, 0, 1)
	}
	if b.PreemptionVulnerability {
		_ = aper.EncodeConstrainedWholeNumber(w, 1, 0, 1)
	} else {
		_ = aper.EncodeConstrainedWholeNumber(w, 0, 0, 1)
	}
	if gbrPresent {
		w.WriteBit(0) // extension marker
		w.WriteBit(0) // iE-Extensions absent
		encodeBitRateForERABSetup(w, gbrInfo.MaxBitrateDL)
		encodeBitRateForERABSetup(w, gbrInfo.MaxBitrateUL)
		encodeBitRateForERABSetup(w, gbrInfo.GuaranteedBitrateDL)
		encodeBitRateForERABSetup(w, gbrInfo.GuaranteedBitrateUL)
	}
	return w.Bytes(), nil
}

// handoverUESecurityCapabilities returns the EEA and EIA octets for the
// Handover Request's UE Security Capabilities IE (TS 36.413 §9.2.1.40). They
// are the UE's own capabilities, so the target eNB can pick an AS algorithm
// it supports (TS 33.401 §7.2.4.2.2); Initial Context Setup echoes the same
// UE network capability bytes. Without a stored capability, the algorithms in
// use are advertised so the target can at least keep the current ones.
func handoverUESecurityCapabilities(ueNetCap []byte, encAlg, intAlg uint8) (eea, eia uint8) {
	if len(ueNetCap) >= 2 {
		return ueNetCap[0], ueNetCap[1]
	}
	if encAlg <= 7 {
		eea = 1 << (7 - encAlg)
	}
	if intAlg <= 7 {
		eia = 1 << (7 - intAlg)
	}
	return eea, eia
}

// sendHandoverRequest sends an S1AP Handover Request to the target eNB.
func (s *Server) sendHandoverRequest(
	targetAddr string,
	mmeUEID uint32,
	erabListValue []byte,
	ueAMBRDown uint64,
	ueAMBRUp uint64,
	nh []byte,
	ncc uint8,
	causeBytes []byte,
	srcToTgt []byte,
	ueNetCap []byte,
	intAlg, encAlg uint8,
	accessRestriction gateway.AccessRestrictionData,
	servingTAI *emm.TAI,
) {
	if causeBytes == nil {
		causeBytes = ies.EncodeCause(ies.CauseGroupRadioNetwork, ies.CauseRadioNetworkUnspecified)
	}

	secCtxValue := encodeSecurityContextIE(nh, ncc)

	encAlgsByte, intAlgsByte := handoverUESecurityCapabilities(ueNetCap, encAlg, intAlg)

	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEHandoverType, Criticality: aper.CriticalityReject, Value: ies.EncodeHandoverType(0)}, // intralte
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: causeBytes},
		{ID: pdu.IEUEAggregateMaxBitrate, Criticality: aper.CriticalityReject, Value: ies.EncodeUEAggregateMaxBitrate(ueAMBRDown, ueAMBRUp)},
		{ID: pdu.IEERABToBeSetupListHOReq, Criticality: aper.CriticalityReject, Value: erabListValue},
		{ID: pdu.IESourceToTargetTransparentContainer, Criticality: aper.CriticalityReject, Value: srcToTgt},
		{ID: pdu.IEUESecurityCapabilities, Criticality: aper.CriticalityReject, Value: ies.EncodeUESecurityCapabilities(encAlgsByte, intAlgsByte)},
		{ID: pdu.IESecurityContext, Criticality: aper.CriticalityReject, Value: secCtxValue},
	}
	// Handover Restriction List (TS 36.413 §9.2.1.22): carry the HSS's
	// NR-as-secondary-RAT-in-E-UTRAN restriction to the target eNB so it
	// doesn't add an NR SCG for a UE that's moving under an active
	// restriction.
	if servingTAI != nil && accessRestriction.NRAsSecondaryRATInEUTRANNotAllowed() {
		ieList = append(ieList, pdu.ProtocolIE{
			ID:          pdu.IEHandoverRestrictionList,
			Criticality: aper.CriticalityIgnore,
			Value:       ies.EncodeHandoverRestrictionList(servingTAI.PLMN, true),
		})
	}
	msg := pdu.BuildInitiatingMessage(pdu.ProcHandoverResourceAllocation, aper.CriticalityReject, ieList)
	s.sendToAddr(targetAddr, msg)
	metrics.S1APMessagesTotal.WithLabelValues("HandoverRequest", "outbound", "sent").Inc()
}

// sendHandoverCommand sends S1AP Handover Command to the source eNB.
// E-RABs the target did not admit go in E-RABtoReleaseListHOCmd (TS 36.413
// §9.1.5.2) so the source eNB stops serving them.
func (s *Server) sendHandoverCommand(srcAddr string, mmeUEID, srcENBUEID uint32, tgtToSrc []byte, notAdmitted []uint8) {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(srcENBUEID)},
		{ID: pdu.IEHandoverType, Criticality: aper.CriticalityReject, Value: ies.EncodeHandoverType(0)},
	}
	if len(notAdmitted) > 0 {
		items := make([]ERABReleaseItem, 0, len(notAdmitted))
		for _, ebi := range notAdmitted {
			items = append(items, ERABReleaseItem{EBI: ebi, CauseGroup: ies.CauseGroupRadioNetwork, Cause: ies.CauseRadioNetworkUnspecified})
		}
		ieList = append(ieList, pdu.ProtocolIE{ID: pdu.IEERABtoReleaseListHOCmd, Criticality: aper.CriticalityIgnore, Value: encodeERABReleaseList(items)})
	}
	ieList = append(ieList, []pdu.ProtocolIE{
		{ID: pdu.IETargetToSourceTransparentContainer, Criticality: aper.CriticalityReject, Value: tgtToSrc},
	}...)
	msg := pdu.BuildSuccessfulOutcome(pdu.ProcHandoverPreparation, aper.CriticalityReject, ieList)
	s.sendToAddr(srcAddr, msg)
	metrics.S1APMessagesTotal.WithLabelValues("HandoverCommand", "outbound", "sent").Inc()
}

// sendHandoverPrepFailure sends S1AP Handover Preparation Failure to the source eNB.
func (s *Server) sendHandoverPrepFailure(srcAddr string, mmeUEID, srcENBUEID uint32, causeBytes []byte) {
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityIgnore, Value: ies.EncodeENBUEApID(srcENBUEID)},
		{ID: pdu.IECause, Criticality: aper.CriticalityIgnore, Value: causeBytes},
	}
	msg := pdu.BuildUnsuccessfulOutcome(pdu.ProcHandoverPreparation, aper.CriticalityReject, ieList)
	s.sendToAddr(srcAddr, msg)
	metrics.S1APMessagesTotal.WithLabelValues("HandoverPrepFailure", "outbound", "sent").Inc()
}
