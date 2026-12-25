package s1ap

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/asn1/aper"
	"github.com/vectorcore/mme/internal/diameter/s13"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	s11teid "github.com/vectorcore/mme/internal/gtpv2/s11"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/models"
	nas "github.com/vectorcore/mme/internal/nas"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/nas/security"
	nastimer "github.com/vectorcore/mme/internal/nas/timer"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/sgsap"
	"github.com/vectorcore/mme/internal/uecontext"
)

// HandleS13Result resumes a per-UE attach after the asynchronous EIR check.
func (s *Server) HandleS13Result(mmeUEID uint32, result s13.Result) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	ue.Lock()
	if ue.AttachStep != uecontext.AttachStepWaitingS13ECA {
		ue.Unlock()
		return
	}
	imsi, remote, enbID := ue.IMSI, ue.ENBGlobalID, ue.ENBS1APID
	ue.AttachStep = uecontext.AttachStepWaitingULA
	ue.Unlock()
	if !result.Allowed {
		cause := emm.CauseNetworkFailure
		reason := "s13-check-failed"
		if result.Verified && result.Status == s13.Blacklisted {
			// TS 24.301 §9.9.3.9 cause #5 is the explicit equipment rejection.
			cause = emm.CauseIMEINotAccepted
			reason = "s13-equipment-blacklisted"
			s.log.Warn("s13: equipment blacklisted", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbID), zap.Uint32("equipment_status", uint32(result.Status)), zap.String("masked_imei", s13.MaskIMEI(result.IMEI)))
			s.log.Debug("s13: blacklist identity", zap.Uint32("mme_ue_id", mmeUEID), zap.String("imei", result.IMEI), zap.String("imeisv", result.IMEISV))
		}
		s.log.Info("s1ap: Attach Reject sent", zap.Uint32("mme_ue_id", mmeUEID), zap.Uint32("enb_ue_id", enbID), zap.Uint8("emm_cause", cause), zap.String("emm_cause_name", emm.CauseName(cause)), zap.String("reason", reason), zap.Uint8("security_header_type", emm.SecurityHeaderPlain))
		metrics.S13AttachRejectsTotal.WithLabelValues(reason).Inc()
		s.sendDownlinkNASTransport(remote, mmeUEID, enbID, emm.EncodeAttachReject(cause))
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}
	_ = imsi
	if err := s.sendULRForUE(ue); err != nil {
		s.sendDownlinkNASTransport(remote, mmeUEID, enbID, emm.EncodeAttachReject(emm.CauseNetworkFailure))
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
	}
}

// S6aClient is the interface the S1AP layer uses to initiate Diameter requests.
// Implemented by internal/diameter/s6a.Handlers.
type S6aClient interface {
	// SendAIR triggers an Authentication-Information-Request to the HSS.
	// The response arrives asynchronously via Server.HandleAIAResult.
	SendAIR(imsi string, plmn [3]byte, mmeUEID uint32) error

	// SendULR triggers an Update-Location-Request to the HSS.
	// The response arrives asynchronously via Server.HandleULAResult.
	SendULR(imsi string, plmn [3]byte, mmeUEID uint32) error

	// SendPUR triggers a Purge-UE-Request to the HSS on detach.
	SendPUR(imsi string) error

	// AbortSLgPositioning cancels any SLs positioning transaction active for
	// mmeUEID (TS 29.171 §7.3.3 Location-Abort-Request), so a detached UE's
	// in-flight PLR doesn't run out its full timeout with no one left to
	// deliver the answer to. Fire-and-forget: no error path, mirrors
	// ClearPendingLPP's shape.
	AbortSLgPositioning(mmeUEID uint32)
}

// HandleSMSRegistrationPending records that the normal ULR is also carrying
// an SMS-in-MME registration request. It never changes EPS attach outcome.
func (s *Server) HandleSMSRegistrationPending(mmeUEID uint32) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	ue.Lock()
	ue.SMSRegistrationState = uecontext.SMSRegistrationPending
	ue.SMSRegistrationCause = ""
	ue.SMSRegistrationAt = time.Now().UTC()
	ue.Unlock()
	s.log.Info("sms: registration requested", zap.Uint32("mme_ue_id", mmeUEID))
	metrics.SMSRegistrationRequestsTotal.Inc()
}

// HandleSMSRegistrationResult records the SMS-specific ULA outcome without
// turning a valid EPS ULA into an attach failure.
func (s *Server) HandleSMSRegistrationResult(mmeUEID uint32, registered bool, cause string) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return
	}
	ue.Lock()
	if registered {
		ue.SMSRegistrationState = uecontext.SMSRegistrationRegistered
		ue.SMSRegistrationCause = ""
	} else {
		ue.SMSRegistrationState = uecontext.SMSRegistrationRejected
		ue.SMSRegistrationCause = cause
	}
	ue.SMSRegistrationAt = time.Now().UTC()
	ue.Unlock()
	if registered {
		metrics.SMSRegistrationSuccessTotal.Inc()
		s.log.Info("sms: registration accepted", zap.Uint32("mme_ue_id", mmeUEID))
		return
	}
	metrics.SMSRegistrationFailuresTotal.WithLabelValues("hss").Inc()
	s.log.Warn("sms: registration rejected", zap.Uint32("mme_ue_id", mmeUEID), zap.String("cause", cause))
}

// HandleAIAResult is called by the S6a layer when an AIA (auth vectors) arrives.
// It stores the challenge and sends a NAS Authentication Request to the UE.
func (s *Server) HandleAIAResult(mmeUEID uint32, rand, xres, autn, kasme []byte, aiaErr error) {
	log := s.log.With(zap.Uint32("mme_ue_id", mmeUEID))

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		log.Warn("s1ap: HandleAIAResult: UE not found")
		return
	}

	ue.Lock()
	if aiaErr != nil {
		log.Warn("s1ap: AIA error, rejecting attach", zap.Error(aiaErr))
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		mmeID := ue.MMEUES1APID
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}

	if len(ue.KeNB) > 0 {
		s.invalidateASSecuritySnapshotLoggedLocked(ue, "security-context-replaced")
	}
	ue.StoreAuthChallenge(rand, xres, autn, kasme)
	ue.AttachStep = uecontext.AttachStepWaitingAuthResp
	mmeID := ue.MMEUES1APID
	enbAddr := ue.ENBGlobalID
	enbUEID := ue.ENBS1APID
	nasKSI := ue.NASKSI
	ue.Unlock()
	if nasKSI > 6 {
		nasKSI = 0
	}

	authReq, err := emm.EncodeAuthenticationRequest(nasKSI, rand, autn)
	if err != nil {
		log.Error("s1ap: failed to encode Auth Request", zap.Error(err))
		return
	}
	s.startT3460(ue, authReq, rand, log)
	s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, authReq)
	metrics.NASProceduresTotal.WithLabelValues("Authentication", "sent").Inc()
	log.Info("s1ap: Authentication Request sent")
}

// HandleULAResult is called by the S6a layer when a ULA (subscription data) arrives.
// Runtime MME sends a Create Session Request over S11. A no-op S11 path remains
// only for unit tests that exercise NAS/S1AP without a GTPv2-C client.
func (s *Server) HandleULAResult(mmeUEID uint32, msisdn, apn string, ulaErr error) {
	var apnCfg *gateway.APNConfiguration
	if apn != "" {
		apnCfg = &gateway.APNConfiguration{ServiceSelection: apn}
	}
	s.HandleULAResultWithAPNConfig(mmeUEID, msisdn, apnCfg, ulaErr)
}

func (s *Server) HandleULAResultWithAPNConfig(mmeUEID uint32, msisdn string, apnConfig *gateway.APNConfiguration, ulaErr error) {
	var profile *gateway.SubscriberProfile
	if apnConfig != nil && apnConfig.ServiceSelection != "" {
		profile = &gateway.SubscriberProfile{
			DefaultContextID: apnConfig.ContextIdentifier,
			APNs: map[string]gateway.APNConfiguration{
				apnConfig.ServiceSelection: *apnConfig,
			},
		}
	}
	s.HandleULAResultWithSubscriberProfile(mmeUEID, msisdn, profile, ulaErr)
}

func (s *Server) HandleULAResultWithSubscriberProfile(mmeUEID uint32, msisdn string, profile *gateway.SubscriberProfile, ulaErr error) {
	log := s.log.With(zap.Uint32("mme_ue_id", mmeUEID))
	apnConfig := profile.DefaultAPNConfiguration()
	apn := ""
	if apnConfig != nil {
		apn = apnConfig.ServiceSelection
	}
	subscribedAPNs := subscriberAPNNames(profile)

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		log.Warn("s1ap: HandleULAResult: UE not found")
		return
	}

	ue.Lock()
	// Inter-MME TAU path: context already imported, just waiting for subscription data.
	if ue.AttachStep == uecontext.AttachStepWaitingULAInterMMETAU {
		if ulaErr == nil {
			if missing := validateDefaultSubscriberPolicy(profile); len(missing) != 0 {
				s10Addr := ue.S10OldMMEAddr
				s10TEID := ue.S10OldMMETEID
				ue.Unlock()
				log.Warn("s1ap: incomplete subscriber policy during inter-MME TAU, rejecting",
					zap.Strings("missing_fields", missing))
				metrics.InterMMETAUTotal.WithLabelValues("subscriber_policy_missing").Inc()
				s.sendTAUReject(mmeUEID, emm.CauseNetworkFailure)
				_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
				s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
				return
			}
			if profile.AccessRestrictionData.WBEUTRANNotAllowed() {
				s10Addr := ue.S10OldMMEAddr
				s10TEID := ue.S10OldMMETEID
				ue.Unlock()
				log.Warn("s1ap: WB-E-UTRAN access restricted by HSS, rejecting inter-MME TAU")
				metrics.InterMMETAUTotal.WithLabelValues("wb_eutran_restricted").Inc()
				s.sendTAUReject(mmeUEID, emm.CauseEPSServicesNotAllowed)
				_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
				s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
				return
			}
			// NB-IoT / LTE-M restrictions (TS 29.272 §7.3.31 bits 6/11/12) must be
			// enforced on TAU exactly like WB-E-UTRAN above: TS 23.401 §4.3.5.7
			// names Attach and TAU side by side (clauses 5.3.2.1 / 5.3.3.1-2) as
			// the points where Access Restriction is signalled/enforced, and
			// explicitly calls out TAU as where a restriction can be freshly
			// obtained from the HSS (e.g. after inter-RAT handover) — so a
			// restriction that blocks a fresh Attach must not be bypassable via
			// inter-MME TAU. ue.IsNBIoT/LTEMIndicated/UECapabilityReported reflect
			// this UE's imported context, independent of profile (the HSS
			// subscription data being validated here).
			if ue.IsNBIoT && profile.AccessRestrictionData.NBIoTNotAllowed() {
				s10Addr := ue.S10OldMMEAddr
				s10TEID := ue.S10OldMMETEID
				ue.Unlock()
				log.Warn("s1ap: NB-IoT access restricted by HSS, rejecting inter-MME TAU")
				metrics.InterMMETAUTotal.WithLabelValues("nbiot_restricted").Inc()
				s.sendTAUReject(mmeUEID, emm.CauseEPSServicesNotAllowed)
				_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
				s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
				return
			}
			if ue.LTEMIndicated && profile.AccessRestrictionData.LTEMNotAllowed() {
				s10Addr := ue.S10OldMMEAddr
				s10TEID := ue.S10OldMMETEID
				ue.Unlock()
				log.Warn("s1ap: LTE-M access restricted by HSS, rejecting inter-MME TAU")
				metrics.InterMMETAUTotal.WithLabelValues("ltem_restricted").Inc()
				s.sendTAUReject(mmeUEID, emm.CauseEPSServicesNotAllowed)
				_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
				s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
				return
			}
			if ue.UECapabilityReported && !ue.LTEMIndicated && profile.AccessRestrictionData.WBEUTRANExceptLTEMNotAllowed() {
				s10Addr := ue.S10OldMMEAddr
				s10TEID := ue.S10OldMMETEID
				ue.Unlock()
				log.Warn("s1ap: WB-E-UTRAN-except-LTE-M access restricted by HSS, rejecting inter-MME TAU")
				metrics.InterMMETAUTotal.WithLabelValues("wb_eutran_except_ltem_restricted").Inc()
				s.sendTAUReject(mmeUEID, emm.CauseEPSServicesNotAllowed)
				_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
				s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
				return
			}
			ue.MSISDN = msisdn
			ue.APN = apn
			ue.UEAMBRDown = profile.UEAMBRDown
			ue.UEAMBRUp = profile.UEAMBRUp
			ue.SubscriberAPNs = subscribedAPNs
			ue.SubscriberAPNConfigs = uecontext.SubscriberAPNConfigsFromProfile(profile)
			ue.AccessRestrictionData = profile.AccessRestrictionData
			ue.NetworkAccessMode = profile.NetworkAccessMode
			ue.SubscribedPeriodicRAUTAUTimer = profile.SubscribedPeriodicRAUTAUTimer
			ue.RATFrequencySelectionPriorityID = profile.RATFrequencySelectionPriorityID
			ue.SubscriberAPNOIReplacement = profile.APNOIReplacement
			ue.MPSPriority = profile.MPSPriority
			ue.RegionalSubscriptionZoneCodes = profile.RegionalSubscriptionZoneCodes
		}
		s10Addr := ue.S10OldMMEAddr
		s10TEID := ue.S10OldMMETEID
		ue.Unlock()

		if ulaErr != nil {
			log.Warn("s1ap: ULA error during inter-MME TAU, rejecting", zap.Error(ulaErr))
			metrics.InterMMETAUTotal.WithLabelValues("ulr_error").Inc()
			s.sendTAUReject(mmeUEID, emm.CauseNetworkFailure)
			_ = s.s10.SendContextAcknowledge(s10Addr, s10TEID, gtpv2.CauseRequestDenied)
			s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
			return
		}
		s.finishInterMMETAU(ue, log, s10Addr, s10TEID)
		return
	}

	if ulaErr != nil {
		log.Warn("s1ap: ULA error, rejecting attach", zap.Error(ulaErr))
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		mmeID := ue.MMEUES1APID
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}

	ue.MSISDN = msisdn
	ue.APN = apn
	ue.DefaultAPN = apn
	ue.UEAMBRDown = profile.UEAMBRDown
	ue.UEAMBRUp = profile.UEAMBRUp
	ue.SubscriberAPNs = subscribedAPNs
	ue.SubscriberAPNConfigs = uecontext.SubscriberAPNConfigsFromProfile(profile)
	ue.AccessRestrictionData = profile.AccessRestrictionData
	ue.NetworkAccessMode = profile.NetworkAccessMode
	ue.SubscribedPeriodicRAUTAUTimer = profile.SubscribedPeriodicRAUTAUTimer
	ue.SubscriberStatus = profile.SubscriberStatus
	ue.OperatorDeterminedBarring = profile.OperatorDeterminedBarring
	ue.RATFrequencySelectionPriorityID = profile.RATFrequencySelectionPriorityID
	ue.SubscriberAPNOIReplacement = profile.APNOIReplacement
	ue.MPSPriority = profile.MPSPriority
	ue.RegionalSubscriptionZoneCodes = profile.RegionalSubscriptionZoneCodes

	imsi := ue.IMSI
	mmeID := ue.MMEUES1APID
	if ue.Barred() {
		pti := ue.PDNRequestPTI
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		log.Warn("s1ap: subscriber operator-determined-barred, rejecting attach",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "operator_determined_barring").Inc()
		esmReject := esm.EncodePDNConnectivityReject(pti, esm.ESMCauseOperatorDetermined)
		rejectPDU := emm.EncodeAttachRejectWithESMContainer(emm.CauseESMFailure, esmReject)
		s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}
	if rejectHandoverOfEmergencyBearerServices(ue.PDNRequestType) {
		pti := ue.PDNRequestPTI
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		log.Warn("s1ap: rejecting attach for handover of emergency bearer services: no emergency P-GW configured",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "handover_emergency_no_pgw").Inc()
		// TS 24.301 §5.5.1.2.5: the ESM procedure failed, so ATTACH REJECT
		// #19 "ESM failure" carries the PDN CONNECTIVITY REJECT (#54).
		esmReject := esm.EncodePDNConnectivityReject(pti, esm.ESMCausePDNConnectionDoesNotExist)
		rejectPDU := emm.EncodeAttachRejectWithESMContainer(emm.CauseESMFailure, esmReject)
		s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}
	if ue.LTEAccessRestricted() {
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		log.Warn("s1ap: WB-E-UTRAN access restricted by HSS, rejecting attach",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "wb_eutran_restricted").Inc()
		rejectPDU := emm.EncodeAttachReject(emm.CauseEPSServicesNotAllowed)
		s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}
	if ue.NBIoTAccessRestricted() {
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		log.Warn("s1ap: NB-IoT access restricted by HSS, rejecting attach",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "nbiot_restricted").Inc()
		rejectPDU := emm.EncodeAttachReject(emm.CauseEPSServicesNotAllowed)
		s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}
	// LTE-M (bit 11) / WB-E-UTRAN-Except-LTE-M (bit 12): usually not yet
	// known at this point (LTE-M status arrives later via UE Capability Info
	// Indication — see enforceLTEMAccessRestriction), so these only fire here
	// when the UE context already carries evidence from earlier in its
	// lifetime (e.g. TAU / re-attach without a fresh context).
	if ue.LTEMAccessRestricted() {
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		log.Warn("s1ap: LTE-M access restricted by HSS, rejecting attach",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "ltem_restricted").Inc()
		rejectPDU := emm.EncodeAttachReject(emm.CauseEPSServicesNotAllowed)
		s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}
	if ue.WBEUTRANExceptLTEMAccessRestricted() {
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		log.Warn("s1ap: WB-E-UTRAN-except-LTE-M access restricted by HSS, rejecting attach",
			zap.String("imsi", imsi))
		metrics.NASProceduresTotal.WithLabelValues("Attach", "wb_eutran_except_ltem_restricted").Inc()
		rejectPDU := emm.EncodeAttachReject(emm.CauseEPSServicesNotAllowed)
		s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}
	if missing := validateDefaultSubscriberPolicy(profile); len(missing) != 0 {
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		log.Warn("s1ap: incomplete subscriber policy, rejecting attach",
			zap.String("imsi", imsi),
			zap.String("default_apn", apn),
			zap.Strings("missing_fields", missing))
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}

	// Unit-test no-op path: build Attach Accept with PDN Connectivity Reject
	// directly when tests construct the server without a GTPv2-C client.
	_, isNoop := s.s11.(NoopS11Client)
	if isNoop {
		// No S-GW: build Attach Accept with PDN Connectivity Reject (Phase 1 backward compat).
		if s.gutiAlloc != nil && ue.GUTI == nil {
			newGUTI, err := s.allocateAttachGUTI(log)
			if err != nil {
				enbAddr := ue.ENBGlobalID
				enbUEID := ue.ENBS1APID
				ue.Unlock()
				rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
				s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
				s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
				return
			}
			ue.GUTI = newGUTI
			ue.Unlock()
			s.ueManager.UpdateGUTI(ue, newGUTI)
			logAssignedGUTI(log, "s1ap: assigned GUTI", mmeID, imsi, newGUTI)
			ue.Lock()
		}
		pti := ue.PDNRequestPTI
		tai := ue.TAI
		guti := ue.GUTI
		attachType := ue.AttachType
		requestedSMSOnly := ue.RequestedSMSOnly
		smsRegistrationState := ue.SMSRegistrationState
		intAlg := ue.IntAlg
		encAlg := ue.EncAlg
		knasInt := make([]byte, len(ue.KNASint))
		copy(knasInt, ue.KNASint)
		knasEnc := make([]byte, len(ue.KNASenc))
		copy(knasEnc, ue.KNASenc)
		dlCount := uint32(ue.DLNASCount)
		ue.AttachStep = uecontext.AttachStepWaitingICSResp
		ue.Unlock()

		t3396, timerErr := s.esmBackoffTimer()
		if timerErr != nil {
			log.Error("s1ap: failed to derive PDN Connectivity Reject T3396", zap.Error(timerErr))
			s.sendDeleteSession(ue)
			return
		}
		esmReject := esm.EncodePDNConnectivityRejectWithBackoff(pti, esm.ESMCauseServiceOptionNotSupported, t3396)
		var taiList []emm.TAI
		if tai != nil {
			taiList = []emm.TAI{*tai}
		}
		attachResult, additionalResult, sgsLAI, sgsNewTMSI, attachEMMCause := s.attachAcceptRegistration(ue, attachType, smsRegistrationState)
		featureSupport := s.epsNetworkFeatureSupport(ue)
		t3412, t3402, t3423, timerErr := s.nasEMMTimers(ue)
		if timerErr != nil {
			log.Error("s1ap: failed to derive Attach Accept timers", zap.Error(timerErr))
			s.sendDeleteSession(ue)
			return
		}
		attachAccept := emm.EncodeAttachAcceptWithParams(emm.AttachAcceptParams{
			AttachResult:             attachResult,
			T3412:                    t3412,
			T3402:                    t3402,
			T3423:                    t3423,
			TAIList:                  taiList,
			GUTI:                     guti,
			ESMContainer:             esmReject,
			EPSNetworkFeatureSupport: featureSupport,
			AdditionalUpdateResult:   additionalResult,
			LAI:                      sgsLAI,
			NewTMSI:                  sgsNewTMSI,
			EMMCause:                 attachEMMCause,
		})

		// TS 24.301 §4.4.5 and TS 33.401 §8.2 regard EEA0 as ciphering.
		// The null cipher leaves the payload unchanged, but the NAS security header
		// must still indicate integrity protected and ciphered (type 2).
		protected, err := nas.EncodeIntegrityAndCiphered(attachAccept, intAlg, encAlg, knasInt, knasEnc, dlCount)
		if err != nil {
			log.Error("s1ap: failed to encode Attach Accept (noop)", zap.Error(err))
			return
		}
		ue.Lock()
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.DLNASCount.Increment()
		if sgsNewTMSI != nil {
			ue.SGsPendingNewTMSI = nil
			ue.SGsSentNewTMSI = sgsNewTMSI
		}
		ue.Unlock()
		s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, protected)
		metrics.NASProceduresTotal.WithLabelValues("Attach", "accept_noop").Inc()
		log.Info("s1ap: Attach Accept sent without ICS (noop S11, no bearer)")
		s.maybeSendSGsLocationUpdateRequest(ue, attachType == emm.AttachTypeCombinedEPSAndIMSI, requestedSMSOnly, sgsap.EPSLocationUpdateTypeIMSIAttach)
		return
	}

	// TS 23.401 §5.3.2.1 step 6, TS 24.301 §6.6.1: the UE set the ESM
	// information transfer flag to send its APN and/or PCO only once NAS
	// security is in place; retrieve them before the PDN connection is set
	// up. The attach resumes in handleAttachESMInformationResponse.
	if ue.PDNRequestESMInfoTransfer {
		ue.AttachStep = uecontext.AttachStepWaitingESMInfo
		pti := ue.PDNRequestPTI
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		if err := s.sendProtectedNAS(ue, esm.EncodeESMInformationRequest(pti), "ESM Information Request"); err != nil {
			log.Error("s1ap: attach: failed to send ESM Information Request", zap.Error(err))
			s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, emm.EncodeAttachReject(emm.CauseNetworkFailure))
			s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
			return
		}
		log.Info("s1ap: attach: ESM Information Request sent", zap.Uint8("pti", pti))
		return
	}
	ue.Unlock()
	s.sendAttachCreateSession(ue, log)
}

// attachPDNAPNLocked picks the APN of the attach PDN connection: the APN the
// UE provided (PDN CONNECTIVITY REQUEST or ESM INFORMATION RESPONSE) when it
// is subscribed, else the subscription default APN (TS 23.401 §5.3.2.1,
// §4.3.8.1). notSubscribed is the UE's APN when it had to be replaced.
func attachPDNAPNLocked(ue *uecontext.Context) (apn string, cfg uecontext.SubscriberAPNConfig, notSubscribed string) {
	defaultAPN := ue.DefaultAPN
	if defaultAPN == "" {
		defaultAPN = ue.APN
	}
	if requested := strings.TrimSpace(ue.PDNRequestAPN); requested != "" {
		if canonical, c, ok := canonicalizeRequestedAPN(requested, ue); ok {
			if c.ServiceSelection == "" {
				c.ServiceSelection = canonical
			}
			return canonical, c, ""
		}
		notSubscribed = requested
	}
	canonical, c, _ := canonicalizeRequestedAPN(defaultAPN, ue)
	if c.ServiceSelection == "" {
		c.ServiceSelection = canonical
	}
	return canonical, c, notSubscribed
}

// gatewayAPNConfig converts a stored APN configuration for PGW selection.
func gatewayAPNConfig(c uecontext.SubscriberAPNConfig) *gateway.APNConfiguration {
	return &gateway.APNConfiguration{
		ContextIdentifier:       c.ContextIdentifier,
		ServiceSelection:        c.ServiceSelection,
		MIPHomeAgentAddresses:   c.MIPHomeAgentAddresses,
		MIPHomeAgentHost:        c.MIPHomeAgentHost,
		MIPHomeAgentRealm:       c.MIPHomeAgentRealm,
		PDNGWAllocationType:     c.PDNGWAllocationType,
		PDNType:                 c.PDNType,
		PDNTypePolicy:           c.PDNTypePolicy,
		QCI:                     c.QCI,
		ARPPriority:             c.ARPPriority,
		PreemptionCapability:    c.PreemptionCapability,
		PreemptionVulnerability: c.PreemptionVulnerability,
		APNAMBRDown:             c.APNAMBRDown,
		APNAMBRUp:               c.APNAMBRUp,
		APNOIReplacement:        c.APNOIReplacement,
	}
}

// sendAttachCreateSession sets up the attach PDN connection once the
// subscription is known and, when the UE asked for it, the ESM information
// transfer is done: it picks the APN and sends the Create Session Request.
func (s *Server) sendAttachCreateSession(ue *uecontext.Context, log *zap.Logger) {
	ue.Lock()
	apn, subscribedCfg, notSubscribedAPN := attachPDNAPNLocked(ue)
	apnConfig := gatewayAPNConfig(subscribedCfg)
	ue.APN = apn
	imsi := ue.IMSI
	msisdn := ue.MSISDN
	mmeID := ue.MMEUES1APID
	subscribedAPNs := append([]string(nil), ue.SubscriberAPNs...)
	if notSubscribedAPN != "" {
		log.Warn("s1ap: attach: UE-requested APN is not subscribed; using the default APN",
			zap.String("requested_apn", notSubscribedAPN),
			zap.String("default_apn", apn))
	}

	// S11 enabled: send Create Session Request, wait for CSRsp in HandleCSRResult.
	localTEID := s11teid.AllocateTEID()
	ue.LocalS11TEID = localTEID
	ue.DefaultEBI = 5
	ue.AttachStep = uecontext.AttachStepWaitingCSRsp
	enbAddr := ue.ENBGlobalID
	enbUEID := ue.ENBS1APID
	ecgieci := ue.ECGIECI
	pco := append([]byte(nil), ue.PCO...)
	roamingState := ue.Roaming
	var ulitac uint16
	if ue.TAI != nil {
		ulitac = ue.TAI.TAC
	}
	attachHI, attachHIGuard := attachHandoverIndication(ue.PDNRequestType, ue.PDNRequestAPN, apn)
	if !attachHI && handoverIndicationForRequestType(ue.PDNRequestType) {
		// Keep the PDN's request type consistent with the CSR so the attach
		// Modify Bearer Request does not carry HI either.
		ue.PDNRequestType = esm.RequestTypeInitial
	}
	requestedAPN := ue.PDNRequestAPN
	pdnPTI := ue.PDNRequestPTI
	requestedPDNType := ue.PDNRequestPDNType
	ue.Unlock()
	if attachHIGuard != "" {
		log.Warn("s1ap: attach PDN request type is handover but the attach PDN is not the requested APN; sending Create Session Request without Handover Indication",
			zap.String("reason", attachHIGuard),
			zap.String("requested_apn", requestedAPN),
			zap.String("attach_apn", apn))
	}

	plmn := s.buildPLMN()
	if roamingState.IsRoaming {
		encoded, err := security.EncodePLMN(roamingState.ServingPLMN.MCC, roamingState.ServingPLMN.MNC)
		if err != nil {
			s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, emm.EncodeAttachReject(emm.CauseNetworkFailure))
			s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
			return
		}
		copy(plmn[:], encoded)
	}
	localIP := net.IP(s.s11LocalIP)
	sgwAddr := ""
	pgwIP := net.IP(s.pgwIP)
	pgwHost, pgwFromHSS := "", false
	var pgwSelReq gateway.PGWRequest
	var pgwSelected *gateway.Selection
	if s.gatewaySel != nil {
		selCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sgwSel, err := s.gatewaySel.SelectSGWFor(selCtx, ulitac, roamingState.ServingPLMN)
		if err != nil {
			log.Error("s1ap: SGW selection failed", zap.Error(err))
			rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
			s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
			s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
			return
		}
		iface := gateway.LogicalInterfaceS5
		if roamingState.IsRoaming {
			if !roamingState.RoamingAllowed || roamingState.HPLMN.MCC == "" || roamingState.ServingPLMN.MCC == "" {
				log.Warn("s1ap: invalid roaming state prevents S5 fallback")
				s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, emm.EncodeAttachReject(emm.CauseNetworkFailure))
				s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
				return
			}
			iface = gateway.LogicalInterfaceS8
		}
		pgwSelReq = gateway.PGWRequest{APN: apn, HPLMN: roamingState.HPLMN, ServingPLMN: roamingState.ServingPLMN, ServingTAC: ulitac, Interface: iface, APNConfig: apnConfig, APNOIReplacement: apnConfig.APNOIReplacement, Handover: attachHI}
		pgwSel, err := s.gatewaySel.SelectPGWFor(selCtx, pgwSelReq)
		if errors.Is(err, gateway.ErrNoSubscribedPGWForHandover) {
			// TS 24.301 §6.5.1.6 b) inside §5.5.1.2.5: ATTACH REJECT #19
			// "ESM failure" with PDN CONNECTIVITY REJECT #54.
			log.Warn("s1ap: rejecting handover attach: no PDN GW from the HSS for the APN",
				zap.String("apn", apn))
			metrics.NASProceduresTotal.WithLabelValues("Attach", "handover_no_subscribed_pgw").Inc()
			esmReject := esm.EncodePDNConnectivityReject(pdnPTI, esm.ESMCausePDNConnectionDoesNotExist)
			s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, emm.EncodeAttachRejectWithESMContainer(emm.CauseESMFailure, esmReject))
			s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
			return
		}
		if err != nil {
			log.Error("s1ap: PGW selection failed", zap.Error(err))
			rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
			s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
			s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
			return
		}
		sgwAddr = sgwSel.UDPAddr()
		pgwIP = pgwSel.Address
		pgwHost, pgwFromHSS = pgwSel.Hostname, pgwSel.Source == gateway.SourceS6A
		pgwSelected = pgwSel
		ue.Lock()
		ue.SGWAddress = sgwAddr
		if ue.PendingPDN != nil {
			ue.PendingPDN.SelectedPGW = append(net.IP(nil), pgwSel.Address...)
			ue.PendingPDN.PGWSelectionSource = pgwSel.Source
			if iface == gateway.LogicalInterfaceS8 {
				ue.PendingPDN.LogicalPGWInterface = uecontext.LogicalPGWInterfaceS8
				ue.PendingPDN.PGWHPLMN = roamingState.HPLMN
				ue.PendingPDN.APNOIReplacement = apnConfig.APNOIReplacement
			} else {
				ue.PendingPDN.LogicalPGWInterface = uecontext.LogicalPGWInterfaceS5
			}
		}
		ue.Unlock()
	}
	ue.Lock()
	ue.AttachSelectedPGW = append(net.IP(nil), pgwIP...)
	ue.AttachSelectedPGWHost = pgwHost
	ue.AttachPGWFromHSS = pgwFromHSS
	ue.Unlock()
	// GTPv2-C ULI TAI/ECGI PLMN uses the TS 29.274 digit layout
	// MCC2|MCC1, MNC3|MCC3, MNC2|MNC1. S1AP stores PLMN bytes in a
	// different layout, so use the serving PLMN built from MME config here.
	uliPLMN := plmn
	cfg := uecontext.SubscriberAPNConfig{
		// TS 23.401 §5.3.1.1: the UE-requested PDN type within the
		// subscription.
		PDNType:                 selectedPDNTypeForRequest(apnConfig.PDNTypePolicy, apnConfig.PDNType, requestedPDNType),
		PDNTypePolicy:           apnConfig.PDNTypePolicy,
		QCI:                     apnConfig.QCI,
		ARPPriority:             apnConfig.ARPPriority,
		PreemptionCapability:    apnConfig.PreemptionCapability,
		PreemptionVulnerability: apnConfig.PreemptionVulnerability,
		APNAMBRUp:               apnConfig.APNAMBRUp,
		APNAMBRDown:             apnConfig.APNAMBRDown,
	}

	csr := &gtpv2.CreateSessionRequest{
		SGWAddress:              sgwAddr,
		IMSI:                    imsi,
		MSISDN:                  msisdn,
		APN:                     apn,
		RATType:                 gtpv2.RATTypeEUTRAN,
		ServingNetwork:          plmn,
		LocalS11TEID:            localTEID,
		LocalS11IP:              localIP,
		PGWIP:                   pgwIP,
		ULIPLMN:                 uliPLMN,
		ULITAC:                  ulitac,
		ULIECI:                  ecgieci,
		PCO:                     pco,
		PDNType:                 cfg.PDNType,
		DefaultEBI:              5,
		BearerQCI:               cfg.QCI,
		BearerPriorityLevel:     cfg.ARPPriority,
		PreemptionCapability:    cfg.PreemptionCapability,
		PreemptionVulnerability: cfg.PreemptionVulnerability,
		UplinkAMBRKbps:          cfg.APNAMBRUp,
		DownlinkAMBRKbps:        cfg.APNAMBRDown,
		HandoverIndication:      attachHI,
	}
	if attachHI {
		log.Info("s1ap: attach PDN request is a handover from non-3GPP access; Create Session Request carries Handover Indication",
			zap.String("apn", apn),
			zap.String("pgw", pgwIP.String()))
	}
	s.armPGWFallback(mmeID, pgwSelected, pgwSelReq, csr, true)
	if err := s.s11.SendCSR(mmeID, csr); err != nil {
		s.disarmPGWFallback(mmeID)
		log.Error("s1ap: SendCSR failed", zap.Error(err))
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		ue, ok2 := s.ueManager.GetByMMEID(mmeID)
		if ok2 {
			ue.Lock()
			enbAddr := ue.ENBGlobalID
			enbUEID := ue.ENBS1APID
			ue.Unlock()
			s.sendDownlinkNASTransport(enbAddr, mmeID, enbUEID, rejectPDU)
			s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		}
		return
	}
	metrics.S11MessagesTotal.WithLabelValues("csr", "initiated").Inc()
	log.Info("s1ap: CSR sent to S-GW",
		zap.String("imsi", imsi),
		zap.String("apn", apn),
		zap.Strings("subscribed_apns", subscribedAPNs),
		zap.Uint32("local_teid", localTEID),
		zap.String("serving_network_hex", hex.EncodeToString(plmn[:])),
		zap.String("uli_plmn_hex", hex.EncodeToString(uliPLMN[:])),
		zap.Uint16("uli_tac", ulitac),
		zap.Uint32("uli_eci", ecgieci),
		zap.String("csr_pco_hex", hex.EncodeToString(pco)))
}

// HandleCSRResult is called by the S11 client when a Create Session Response arrives.
func (s *Server) HandleCSRResult(mmeUEID uint32, resp *gtpv2.CreateSessionResponse, err error) {
	log := s.log.With(zap.Uint32("mme_ue_id", mmeUEID))

	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		s.disarmPGWFallback(mmeUEID)
		log.Warn("s1ap: HandleCSRResult: UE not found")
		return
	}
	if s.retryCSRWithoutSubscribedPGW(ue, mmeUEID, resp, err, log) {
		return
	}

	ue.Lock()
	hasPendingPDN := ue.PendingPDN != nil
	ue.Unlock()
	if hasPendingPDN {
		s.handlePendingPDNCSRResult(ue, resp, err, log)
		return
	}

	if err != nil && errors.Is(err, gtpv2.ErrRequestTimeout) {
		ue.Lock()
		step := ue.AttachStep
		ue.Unlock()
		if step != uecontext.AttachStepWaitingCSRsp {
			log.Info("s1ap: Create Session Request timed out after the attach moved on; ignored", zap.Uint8("attach_step", step))
			return
		}
	}
	if err != nil {
		log.Warn("s1ap: CSRsp error, rejecting attach", zap.Error(err))
		ue.Lock()
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		s.sendDownlinkNASTransport(enbAddr, mmeUEID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}

	if !gtpv2.IsAcceptedCause(resp.Cause) {
		log.Warn("s1ap: CSRsp rejected",
			zap.Uint8("cause", resp.Cause),
			zap.String("cause_name", gtpv2.CauseName(resp.Cause)))
		ue.Lock()
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		s.sendDownlinkNASTransport(enbAddr, mmeUEID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}
	if resp.EBI == 0 {
		log.Warn("s1ap: CSRsp accepted without valid bearer EBI, rejecting attach")
		ue.Lock()
		enbAddr := ue.ENBGlobalID
		enbUEID := ue.ENBS1APID
		ue.Unlock()
		rejectPDU := emm.EncodeAttachReject(emm.CauseNetworkFailure)
		s.sendDownlinkNASTransport(enbAddr, mmeUEID, enbUEID, rejectPDU)
		s.releaseRejectedUE(ue, ies.CauseNASNormalRelease)
		return
	}

	// Combined attach: the Attach Accept waits for the SGs Location Update
	// outcome (TS 29.118 §5.2.2.3) so it can carry the LAI and TMSI, or the
	// right EMM cause for an EPS-only result.
	if s.deferAttachAcceptForSGsLocationUpdate(ue, mmeUEID, resp, log) {
		return
	}

	ue.Lock()
	imsi := ue.IMSI
	ue.SGWC_TEID = resp.SGWC_TEID
	ue.SGWC_IP = resp.SGWC_IP
	ue.SGWU_TEID = resp.SGWU_TEID
	ue.SGWU_IP = resp.SGWU_IP
	ue.UEIPv4 = resp.UEIPv4
	ue.UEIPv6 = append(net.IP(nil), resp.UEIPv6...)
	ue.DefaultEBI = resp.EBI
	ue.PGWPCO = append(ue.PGWPCO[:0], resp.PCO...)
	if s.gutiAlloc != nil && ue.GUTI == nil {
		newGUTI, err := s.allocateAttachGUTI(log)
		if err != nil {
			ue.Unlock()
			s.sendDeleteSession(ue)
			s.ueManager.Remove(ue)
			return
		}
		ue.GUTI = newGUTI
		ue.Unlock()
		s.ueManager.UpdateGUTI(ue, newGUTI)
		logAssignedGUTI(log, "s1ap: assigned GUTI", mmeUEID, imsi, newGUTI)
		ue.Lock()
	}

	pti := ue.PDNRequestPTI
	tai := ue.TAI
	guti := ue.GUTI
	attachType := ue.AttachType
	smsRegistrationState := ue.SMSRegistrationState
	intAlg := ue.IntAlg
	encAlg := ue.EncAlg
	knasInt := make([]byte, len(ue.KNASint))
	copy(knasInt, ue.KNASint)
	knasEnc := make([]byte, len(ue.KNASenc))
	copy(knasEnc, ue.KNASenc)
	dlCount := uint32(ue.DLNASCount)
	ue.AttachStep = uecontext.AttachStepWaitingICSResp
	mmeID := ue.MMEUES1APID
	ueIPv4 := ue.UEIPv4
	ueIPv6 := append(net.IP(nil), ue.UEIPv6...)
	requestedPDNType := ue.PDNRequestPDNType
	apn := ue.APN
	ebi := ue.DefaultEBI
	sgwuTEID := ue.SGWU_TEID
	sgwuIP := ue.SGWU_IP
	pgwPCO := append([]byte(nil), ue.PGWPCO...)
	apnPolicy := uecontext.SubscriberAPNConfig{QCI: 9}
	if cfg, ok := ue.SubscriberAPNConfigs[apn]; ok {
		apnPolicy = cfg
	} else {
		for configuredAPN, cfg := range ue.SubscriberAPNConfigs {
			if strings.EqualFold(configuredAPN, apn) {
				apnPolicy = cfg
				break
			}
		}
	}
	if ue.PDNs == nil {
		ue.PDNs = make(map[string]*uecontext.PDNContext)
	}
	ue.PDNs[apn] = &uecontext.PDNContext{
		APN:                        apn,
		ProcedureTransactionID:     pti,
		RequestType:                ue.PDNRequestType,
		PDNType:                    selectedPDNTypeForRequest(apnPolicy.PDNTypePolicy, apnPolicy.PDNType, requestedPDNType),
		RequestedPDNType:           requestedPDNType,
		SubscribedPDNType:          apnPolicy.PDNType,
		SubscribedPDNTypePolicy:    apnPolicy.PDNTypePolicy,
		NetworkPDNType:             resp.PDNType,
		DefaultEBI:                 ebi,
		QCI:                        apnPolicy.QCI,
		ARPPriority:                apnPolicy.ARPPriority,
		PreemptionCapability:       apnPolicy.PreemptionCapability,
		PreemptionVulnerability:    apnPolicy.PreemptionVulnerability,
		APNAMBRDown:                apnPolicy.APNAMBRDown,
		APNAMBRUp:                  apnPolicy.APNAMBRUp,
		LocalS11TEID:               ue.LocalS11TEID,
		SGWAddress:                 ue.SGWAddress,
		SGWC_TEID:                  ue.SGWC_TEID,
		SGWC_IP:                    append(net.IP(nil), ue.SGWC_IP...),
		SGWU_TEID:                  ue.SGWU_TEID,
		SGWU_IP:                    append(net.IP(nil), ue.SGWU_IP...),
		UEIPv4:                     append(net.IP(nil), ue.UEIPv4...),
		UEIPv6:                     append(net.IP(nil), ueIPv6...),
		UEPCO:                      append([]byte(nil), ue.PCO...),
		PGWPCO:                     append([]byte(nil), ue.PGWPCO...),
		SelectedPGW:                append(net.IP(nil), ue.AttachSelectedPGW...),
		SelectedPGWHost:            ue.AttachSelectedPGWHost,
		PGWFromHSS:                 ue.AttachPGWFromHSS,
		State:                      "activating",
		SessionCreatedAt:           time.Now(),
		LastSuccessfulS11Procedure: "create-session-response",
	}
	if ue.Roaming.IsRoaming {
		ue.PDNs[apn].LogicalPGWInterface = uecontext.LogicalPGWInterfaceS8
		ue.PDNs[apn].PGWHPLMN = ue.Roaming.HPLMN
		ue.PDNs[apn].APNOIReplacement = apnPolicy.APNOIReplacement
		ue.PDNs[apn].SelectedPGW = append(net.IP(nil), resp.PGWC_IP...)
		ue.PDNs[apn].PGWSelectionSource = "s8"
	} else {
		ue.PDNs[apn].LogicalPGWInterface = uecontext.LogicalPGWInterfaceS5
	}
	ue.Unlock()

	// Build ESM Activate Default EPS Bearer Context Request
	esmAPN := s.apnForNAS(apn)
	downgradeCause := negotiatedPDNTypeCause(requestedPDNType, apnPolicy.PDNTypePolicy, resp.PDNType, ueIPv4)
	esmAccept := esm.EncodeActivateDefaultEPSBearerContextRequest(pti, esmAPN, ebi, nasPDNAddress(resp.PDNType, ueIPv4, ueIPv6), apnPolicy.QCI, apnPolicy.APNAMBRUp, apnPolicy.APNAMBRDown, downgradeCause, pgwPCO, esm.ActivateDefaultBearerOptionalIEs{})

	var taiList []emm.TAI
	if tai != nil {
		taiList = []emm.TAI{*tai}
	}
	attachResult, additionalResult, sgsLAI, sgsNewTMSI, attachEMMCause := s.attachAcceptRegistration(ue, attachType, smsRegistrationState)
	featureSupport := s.epsNetworkFeatureSupport(ue)
	t3412, t3402, t3423, timerErr := s.nasEMMTimers(ue)
	if timerErr != nil {
		log.Error("s1ap: failed to derive Attach Accept timers", zap.Error(timerErr))
		s.sendDeleteSession(ue)
		return
	}
	attachAccept := emm.EncodeAttachAcceptWithParams(emm.AttachAcceptParams{
		AttachResult:             attachResult,
		T3412:                    t3412,
		T3402:                    t3402,
		T3423:                    t3423,
		TAIList:                  taiList,
		GUTI:                     guti,
		ESMContainer:             esmAccept,
		EPSNetworkFeatureSupport: featureSupport,
		AdditionalUpdateResult:   additionalResult,
		LAI:                      sgsLAI,
		NewTMSI:                  sgsNewTMSI,
		EMMCause:                 attachEMMCause,
	})

	// EEA0 is a null cipher, not an integrity-only procedure. It uses header type 2.
	protected, encErr := nas.EncodeIntegrityAndCiphered(attachAccept, intAlg, encAlg, knasInt, knasEnc, dlCount)
	if encErr != nil {
		log.Error("s1ap: failed to encode Attach Accept", zap.Error(encErr))
		s.sendDeleteSession(ue)
		return
	}
	ue.Lock()
	ue.DLNASCount.Increment()
	if sgsNewTMSI != nil {
		ue.SGsPendingNewTMSI = nil
		ue.SGsSentNewTMSI = sgsNewTMSI
	}
	ue.Unlock()

	t3412ConfiguredSeconds := s.nasCfg.Timers.T3412
	if t3412ConfiguredSeconds <= 0 {
		t3412ConfiguredSeconds = nastimer.DefaultT3412
	}
	log.Debug("s1ap: Attach Accept NAS constructed",
		zap.String("nas_message", "AttachAccept"),
		zap.Uint32("mme_ue_id", mmeID),
		zap.Uint8("ebi", ebi),
		zap.Uint8("attach_result", attachResult),
		zap.String("apn", apn),
		zap.String("paa_ipv4", ueIPv4.String()),
		zap.String("paa_ipv6", ueIPv6.String()),
		zap.Bool("ims_voice_over_ps_configured", s.nasCfg.EPSNetworkFeatureSupport.IMSVoiceOverPS),
		zap.Bool("ims_voice_over_ps_advertised", featureSupport != nil && featureSupport.IMSVoiceOverPSSessionInS1Mode),
		zap.String("eps_network_feature_support_hex", hex.EncodeToString(encodeFeatureSupportForLog(featureSupport))),
		zap.String("integrity_algorithm", nasIntegrityAlgorithmName(intAlg)),
		zap.String("ciphering_algorithm", nasCipheringAlgorithmName(encAlg)),
		zap.Bool("eea0_null_cipher", encAlg == security.AlgIDEEA0),
		zap.Uint32("dl_nas_count", dlCount),
		zap.Uint8("nas_sequence_number", protected[5]),
		zap.Uint8("security_header_type", protected[0]>>4),
		zap.String("security_header_name", nasSecurityHeaderName(protected[0]>>4)),
		zap.Uint8("protocol_discriminator", protected[0]&0x0f),
		zap.String("esm_apn", esmAPN),
		zap.Int("esm_container_len", len(esmAccept)),
		zap.Int("attach_accept_len", len(attachAccept)),
		zap.Int("protected_nas_pdu_len", len(protected)),
		zap.String("plain_nas_hex", hex.EncodeToString(attachAccept)),
		zap.String("protected_nas_hex", hex.EncodeToString(protected)),
		zap.Int("t3412_configured_seconds", t3412ConfiguredSeconds),
		zap.String("t3412_encoded_octet", fmt.Sprintf("0x%02x", t3412)),
		zap.Int("t3412_effective_seconds", nastimer.DecodeGPRSTimer(t3412)))

	// E-RAB QoS must match the EPS bearer QoS sent to the UE in the Attach
	// Accept, the same subscribed values Service Request and handover use.
	bearer := &BearerInfo{
		EBI:                     ebi,
		QCI:                     apnPolicy.QCI,
		ARPPriority:             apnPolicy.ARPPriority,
		PreemptionCapability:    apnPolicy.PreemptionCapability,
		PreemptionVulnerability: apnPolicy.PreemptionVulnerability,
		SGWU_TEID:               sgwuTEID,
		SGWU_IP:                 sgwuIP.To4(),
	}
	if err := s.SendInitialContextSetup(mmeID, protected, bearer); err != nil {
		log.Error("s1ap: SendInitialContextSetup failed", zap.Error(err))
		s.sendDeleteSession(ue)
		return
	}
	metrics.NASProceduresTotal.WithLabelValues("Attach", "accept").Inc()
	log.Info("s1ap: ICS sent with E-RAB", zap.Uint8("ebi", ebi),
		zap.String("ue_ipv4", ueIPv4.String()),
		zap.Uint8("attach_result", attachResult))
}

// HandleMBRResult is called when a Modify Bearer Response arrives.
func (s *Server) HandleMBRResult(mmeUEID uint32, correlationID string, resp *gtpv2.ModifyBearerResponse, err error) {
	if correlationID != "" {
		if s.handleSessionMBRResult(mmeUEID, correlationID, resp, err) {
			return
		}
		if s.handlePendingERABModificationMBRResult(mmeUEID, correlationID, resp, err) {
			return
		}
	}
	if ue, ok := s.ueManager.GetByMMEID(mmeUEID); ok {
		ue.Lock()
		for _, pdn := range ue.PDNs {
			if pdn.State != "modify-bearer-pending" {
				continue
			}
			if err == nil && resp != nil && !gtpv2.IsAcceptedCause(resp.Cause) {
				canRetry := resp.Cause == gtpv2.CauseRequestRejected &&
					pdn.NASAccepted && pdn.ERABEstablished &&
					pdn.ModifyBearerRetryAttempts < 2 &&
					!hasPendingCreateBearerForLinkedEBILocked(ue, pdn.DefaultEBI)
				if canRetry {
					ebi := pdn.DefaultEBI
					apn := pdn.APN
					pdn.ModifyBearerRetryAttempts++
					pdn.ModifyBearerSent = false
					pdn.ModifyBearerDeferred = true
					pdn.State = "access-established"
					attempt := pdn.ModifyBearerRetryAttempts
					ue.Unlock()
					s.log.Warn("s1ap: transient IMS Modify Bearer rejection; scheduling retry",
						zap.String("apn", apn), zap.Uint8("ebi", ebi), zap.Uint8("cause", resp.Cause), zap.Uint8("attempt", attempt))
					time.AfterFunc(40*time.Millisecond, func() {
						if currentUE, ok := s.ueManager.GetByMMEID(mmeUEID); ok {
							s.maybeAdvanceDefaultBearer(currentUE, ebi, "modify-bearer-cause-94-retry", s.log)
						}
					})
					return
				}
				err = fmt.Errorf("S11 Modify Bearer rejected: cause=%d (%s)", resp.Cause, gtpv2.CauseName(resp.Cause))
			}
			if err != nil {
				// The S-GW no longer has the session: the PDN cannot recover
				// on its own, so it is released and the UE asked to
				// re-establish it.
				sessionLost := resp != nil && resp.Cause == gtpv2.CauseContextNotFound && pdn.DefaultEBI != ue.DefaultEBI
				pdn.ModifyBearerAccepted = false
				pdn.ModifyBearerFailed = true
				pdn.ModifyBearerDeferred = false
				pdn.ModifyBearerFallbackSent = false
				pdn.State = "modify-bearer-failed"
				apn := pdn.APN
				ebi := pdn.DefaultEBI
				nasAccepted := pdn.NASAccepted
				erabEstablished := pdn.ERABEstablished
				ue.StopTimer(imsModifyBearerSettleTimerName(ebi))
				ue.StopTimer(imsModifyBearerTimerName(ebi))
				ue.Unlock()
				s.log.Warn("s1ap: PDN Modify Bearer failed",
					zap.Uint32("mme_ue_id", mmeUEID),
					zap.String("apn", apn),
					zap.Uint8("ebi", ebi),
					zap.Bool("nas_accepted", nasAccepted),
					zap.Bool("erab_established", erabEstablished),
					zap.Error(err))
				s.logPostICSDebugWindow(ue, "modify_bearer_failed",
					zap.String("apn", apn),
					zap.Uint8("ebi", ebi))
				s.failDDNPagingIfPending(ue, "modify_bearer_failed")
				s.failPendingCreateBearersForLinkedEBI(ue, ebi, gtpv2.CauseRequestRejected, "modify_bearer_failed")
				if sessionLost {
					s.disconnectPDNByNetworkWithCause(ue, ebi, esm.ESMCauseReactivationRequested, "modify_bearer_context_not_found", s.log.With(zap.Uint32("mme_ue_id", mmeUEID)))
				}
				return
			}
			pdn.ModifyBearerAccepted = true
			pdn.ModifyBearerFailed = false
			pdn.ModifyBearerDeferred = false
			pdn.ModifyBearerFallbackSent = false
			pdn.LastSuccessfulS11Procedure = "modify-bearer-response"
			if pdn.NASAccepted && pdn.ERABEstablished {
				pdn.State = "active"
			} else {
				pdn.State = "access-established"
			}
			apn := pdn.APN
			ebi := pdn.DefaultEBI
			nasAccepted := pdn.NASAccepted
			erabEstablished := pdn.ERABEstablished
			ue.StopTimer(imsModifyBearerSettleTimerName(ebi))
			ue.StopTimer(imsModifyBearerTimerName(ebi))
			ue.Unlock()
			s.log.Info("s1ap: PDN Modify Bearer accepted",
				zap.Uint32("mme_ue_id", mmeUEID),
				zap.String("apn", apn),
				zap.Uint8("ebi", ebi),
				zap.Bool("nas_accepted", nasAccepted),
				zap.Bool("erab_established", erabEstablished))
			s.logPostICSDebugWindow(ue, "modify_bearer_accepted",
				zap.String("apn", apn),
				zap.Uint8("ebi", ebi))
			s.completeDDNPagingIfPending(ue, "modify_bearer_accepted", []uint8{ebi})
			s.maybeAdvanceDefaultBearer(ue, ebi, "modify-bearer-accepted", s.log)
			// TS 23.401 §5.3.2.1 step 25 / §5.10.2 step 15: after the Modify
			// Bearer Response, tell the HSS which PGW serves this APN.
			s.maybeNotifyPGWIdentity(ue, ebi, s.log.With(zap.Uint32("mme_ue_id", mmeUEID)))
			return
		}
		ue.Unlock()
	}
	if err != nil {
		s.log.Warn("s1ap: MBRsp error (data path may degrade)",
			zap.Uint32("mme_ue_id", mmeUEID), zap.Error(err))
		return
	}
	s.log.Info("s1ap: MBR accepted, data path established", zap.Uint32("mme_ue_id", mmeUEID))
	if ue, ok := s.ueManager.GetByMMEID(mmeUEID); ok {
		s.logPostICSDebugWindow(ue, "mbr_accepted_generic")
	}
}

// HandleDSRResult is called when a Delete Session Response arrives.
func (s *Server) HandleDSRResult(mmeUEID uint32, linkedEBI uint8, err error) {
	if err != nil {
		s.log.Warn("s1ap: DSRsp error",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint8("linked_ebi", linkedEBI),
			zap.Error(err))
		// Terminal implicit detach is a local ownership boundary. A rejected
		// DSR is recorded and that PDN is completed locally; the overall
		// cleanup deadline remains the safety net for missing responses.
		if ue, ok := s.ueManager.GetByMMEID(mmeUEID); ok {
			ue.Lock()
			terminal := ue.ImplicitDetachCleanupStarted
			pdnDisconnect := false
			if pdn := findPDNByLinkedEBILocked(ue, linkedEBI); pdn != nil && pdn.DisconnectRequested {
				pdnDisconnect = true
			}
			ue.Unlock()
			if terminal {
				metrics.ImplicitDetachCleanupFailuresTotal.Inc()
			}
			// A PDN disconnection whose session the S-GW will not delete
			// (e.g. Context Not Found) is completed locally as well.
			if (terminal || pdnDisconnect) && s.cleanupDisconnectedPDN(mmeUEID, linkedEBI, "s11-delete-session-failed") {
				if terminal && s.detachedUEDeleteSessionsComplete(mmeUEID) {
					s.cleanupDetachedUE(mmeUEID, "implicit-detach-dsr-failed")
				}
			}
		}
		return
	}
	s.log.Info("s1ap: DSRsp accepted, session deleted",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint8("linked_ebi", linkedEBI))
	if s.cleanupDisconnectedPDN(mmeUEID, linkedEBI, "s11-delete-session") {
		if s.detachedUEDeleteSessionsComplete(mmeUEID) {
			s.cleanupDetachedUE(mmeUEID, "s11-delete-session")
		}
		return
	}
	s.cleanupDetachedUE(mmeUEID, "s11-delete-session")
}

func (s *Server) cleanupDisconnectedPDN(mmeUEID uint32, linkedEBI uint8, reason string) bool {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return false
	}
	ue.Lock()
	var targetAPN string
	var removedLinkedEBI uint8
	for apn, pdn := range ue.PDNs {
		if pdn == nil || pdn.State != "pdn-disconnect-delete-session-pending" {
			continue
		}
		if linkedEBI != 0 && pdn.DefaultEBI != linkedEBI {
			continue
		}
		targetAPN = apn
		removedLinkedEBI = pdn.DefaultEBI
		stopDefaultT3485Locked(ue, pdn)
		delete(ue.PDNs, apn)
		break
	}
	if targetAPN == "" {
		ue.Unlock()
		return false
	}
	for ebi, proc := range ue.DedicatedBearers {
		if proc != nil && proc.LinkedEBI == removedLinkedEBI {
			delete(ue.DedicatedBearers, ebi)
		}
	}
	for key, tx := range ue.PendingBearerTransactions {
		if tx == nil || tx.LinkedEBI != removedLinkedEBI {
			continue
		}
		for _, proc := range tx.Bearers {
			stopDedicatedT3485Locked(ue, proc)
		}
		delete(ue.PendingERABProcedures, tx.ID)
		delete(ue.PendingBearerTransactions, key)
	}
	imsi := ue.IMSI
	ue.Unlock()
	s.log.Info("s1ap: PDN context removed after DSRsp",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.String("apn", targetAPN),
		zap.Uint8("linked_ebi", removedLinkedEBI),
		zap.String("reason", reason))
	s.resumeDeferredPDNRequest(mmeUEID, removedLinkedEBI)
	return true
}

func (s *Server) cleanupDetachedUE(mmeUEID uint32, reason string) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		s.log.Debug("s1ap: detached UE cleanup skipped, context already removed",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("reason", reason))
		return
	}

	ue.Lock()
	emmState := ue.EMMState
	imsi := ue.IMSI
	s1ReleasePending := ue.DetachS1ReleasePending
	ue.ImplicitDetachCleanupGeneration++
	ue.ImplicitDetachCleanupTimerActive = false
	ue.ImplicitDetachCleanupDeadline = time.Time{}
	ue.StopTimer(uecontext.TimerImplicitDetachCleanup)
	ue.Unlock()
	if emmState != emm.StateDeregisteredInitiated {
		s.log.Debug("s1ap: DSRsp cleanup skipped, UE is not detaching",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.String("emm_state", emmState.String()),
			zap.String("reason", reason))
		return
	}
	if s1ReleasePending {
		// The eNB still holds the UE-associated logical S1 connection; its
		// UE Context Release Complete must find this context (TS 36.413
		// §8.3.3), so removal is left to that handler or the release guard.
		s.log.Info("s1ap: detached UE context kept until UE Context Release Complete",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("imsi", imsi),
			zap.String("reason", reason))
		return
	}

	s.cleanupUEOwnedSMS(ue)
	s.ueManager.Remove(ue)
	metrics.AttachedUEs.Dec()
	s.persistUERecoverySnapshot(ue, models.RecoveryStateDetached, "DELETED")
	s.log.Info("s1ap: detached UE context removed",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.String("reason", reason))
}

// detachS1ReleaseGuard bounds how long a detached UE context waits for the
// eNB's UE Context Release Complete before it is removed locally.
var detachS1ReleaseGuard = 10 * time.Second

// sendDetachUEContextReleaseCommand releases the S1 connection of a detaching
// UE and arms the guard that finalizes the context if the eNB never answers.
func (s *Server) sendDetachUEContextReleaseCommand(ue *uecontext.Context, enbAddr string, mmeUEID, enbUEID uint32) {
	owner := ue
	ue.Lock()
	if ue.DetachS1ReleasePending {
		ue.StartTimer(uecontext.TimerDetachS1Release, detachS1ReleaseGuard, func() { s.onDetachS1ReleaseTimeout(mmeUEID, owner) })
	}
	ue.Unlock()
	s.sendUEContextReleaseCommand(enbAddr, mmeUEID, enbUEID)
}

func (s *Server) onDetachS1ReleaseTimeout(mmeUEID uint32, owner *uecontext.Context) {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok || ue != owner {
		return
	}
	ue.Lock()
	if !ue.DetachS1ReleasePending {
		ue.Unlock()
		return
	}
	ue.DetachS1ReleasePending = false
	imsi := ue.IMSI
	ue.Unlock()
	s.log.Warn("s1ap: no UE Context Release Complete for detached UE; removing context",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.Duration("guard", detachS1ReleaseGuard))
	s.cleanupDetachedUE(mmeUEID, "detach-s1-release-timeout")
}

func (s *Server) detachedUEDeleteSessionsComplete(mmeUEID uint32) bool {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return false
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.EMMState != emm.StateDeregisteredInitiated {
		return false
	}
	if ue.SGWC_TEID != 0 {
		return false
	}
	for _, pdn := range ue.PDNs {
		if pdn == nil {
			continue
		}
		if pdn.State == "pdn-disconnect-delete-session-pending" || pdn.SGWC_TEID != 0 {
			return false
		}
	}
	return true
}

// sendDeleteSession sends a GTPv2-C Delete Session Request to the S-GW for the given UE.
// It resolves the linked default bearer from the authoritative PDN context when
// present and clears the selected control-plane TEID under lock so repeated calls
// stay idempotent across detach and UE context release cleanup.
func (s *Server) sendDeleteSession(ue *uecontext.Context) {
	ue.Lock()
	sgwcTEID, sgwAddr, ebi, imsi, mmeID, apn := resolveDeleteSessionTargetLocked(ue)
	localS11TEID := ue.LocalS11TEID
	ecgieci := ue.ECGIECI
	var ulitac uint16
	if ue.TAI != nil {
		ulitac = ue.TAI.TAC
	}
	ue.Unlock()

	if sgwcTEID == 0 {
		return // no session established, or DSR already sent
	}
	req := s.buildDeleteSessionRequest(sgwAddr, sgwcTEID, ebi, localS11TEID, ulitac, ecgieci)
	s.log.Info("s1ap: sending Delete Session Request",
		zap.String("imsi", imsi),
		zap.Uint32("mme_ue_id", mmeID),
		zap.String("apn", apn),
		zap.Uint8("ebi", ebi),
		zap.Uint32("sgwc_teid", sgwcTEID))
	if err := s.s11.SendDSR(mmeID, req); err != nil {
		s.log.Warn("s1ap: SendDSR failed", zap.Uint32("mme_ue_id", mmeID), zap.Error(err))
	}
}

func (s *Server) sendDeleteSessionsForDetach(ue *uecontext.Context) {
	ue.Lock()
	if ue.DefaultEBI != 0 && ue.APN != "" {
		_ = findPDNByLinkedEBILocked(ue, ue.DefaultEBI)
	}
	linkedEBIs := make([]uint8, 0, len(ue.PDNs))
	seen := make(map[uint8]struct{}, len(ue.PDNs))
	for _, pdn := range ue.PDNs {
		if pdn == nil || pdn.DefaultEBI == 0 || pdn.SGWC_TEID == 0 {
			continue
		}
		if _, ok := seen[pdn.DefaultEBI]; ok {
			continue
		}
		seen[pdn.DefaultEBI] = struct{}{}
		linkedEBIs = append(linkedEBIs, pdn.DefaultEBI)
	}
	legacyPending := ue.SGWC_TEID != 0
	ue.Unlock()

	if len(linkedEBIs) == 0 {
		if legacyPending {
			s.sendDeleteSession(ue)
		}
		return
	}
	for _, linkedEBI := range linkedEBIs {
		s.sendDeleteSessionForPDN(ue, linkedEBI, s.log)
	}
}

func resolveDeleteSessionTargetLocked(ue *uecontext.Context) (uint32, string, uint8, string, uint32, string) {
	sgwcTEID := ue.SGWC_TEID
	sgwAddr := ue.SGWAddress
	ebi := ue.DefaultEBI
	imsi := ue.IMSI
	mmeID := ue.MMEUES1APID
	apn := ue.APN
	if sgwcTEID == 0 {
		return 0, sgwAddr, ebi, imsi, mmeID, apn
	}
	if pdn := resolvePDNForDeleteSessionLocked(ue, sgwcTEID); pdn != nil {
		if pdn.DefaultEBI != 0 {
			ebi = pdn.DefaultEBI
		}
		if pdn.SGWAddress != "" {
			sgwAddr = pdn.SGWAddress
		}
		if pdn.APN != "" {
			apn = pdn.APN
		}
		pdn.SGWC_TEID = 0
	}
	ue.SGWC_TEID = 0
	return sgwcTEID, sgwAddr, ebi, imsi, mmeID, apn
}

func resolvePDNForDeleteSessionLocked(ue *uecontext.Context, sgwcTEID uint32) *uecontext.PDNContext {
	if ue == nil || sgwcTEID == 0 {
		return nil
	}
	for _, pdn := range ue.PDNs {
		if pdn == nil {
			continue
		}
		if pdn.SGWC_TEID == sgwcTEID {
			return pdn
		}
	}
	if ue.APN != "" {
		if pdn := ue.PDNs[ue.APN]; pdn != nil && pdn.SGWC_TEID != 0 {
			return pdn
		}
	}
	for _, pdn := range ue.PDNs {
		if pdn == nil || pdn.SGWC_TEID == 0 {
			continue
		}
		return pdn
	}
	return nil
}

func (s *Server) sendDeleteSessionForPDN(ue *uecontext.Context, linkedEBI uint8, log *zap.Logger) {
	ue.Lock()
	pdn := findPDNByLinkedEBILocked(ue, linkedEBI)
	if pdn == nil {
		ue.Unlock()
		return
	}
	sgwcTEID := pdn.SGWC_TEID
	sgwAddr := pdn.SGWAddress
	apn := pdn.APN
	mmeID := ue.MMEUES1APID
	imsi := ue.IMSI
	localS11TEID := pdn.LocalS11TEID
	if localS11TEID == 0 {
		localS11TEID = ue.LocalS11TEID
	}
	ecgieci := ue.ECGIECI
	var ulitac uint16
	if ue.TAI != nil {
		ulitac = ue.TAI.TAC
	}
	pdn.SGWC_TEID = 0
	pdn.State = "pdn-disconnect-delete-session-pending"
	if ue.DefaultEBI == linkedEBI || ue.SGWC_TEID == sgwcTEID {
		ue.SGWC_TEID = 0
	}
	ue.Unlock()

	if sgwcTEID == 0 {
		log.Info("s1ap: PDN disconnect completed without DSR",
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("imsi", imsi),
			zap.String("apn", apn),
			zap.Uint8("linked_ebi", linkedEBI))
		s.cleanupDisconnectedPDN(mmeID, linkedEBI, "no-s11-session")
		return
	}
	log.Info("s1ap: sending PDN Delete Session Request",
		zap.Uint32("mme_ue_id", mmeID),
		zap.String("imsi", imsi),
		zap.String("apn", apn),
		zap.Uint8("linked_ebi", linkedEBI),
		zap.Uint32("sgwc_teid", sgwcTEID))
	req := s.buildDeleteSessionRequest(sgwAddr, sgwcTEID, linkedEBI, localS11TEID, ulitac, ecgieci)
	if err := s.s11.SendDSR(mmeID, req); err != nil {
		log.Warn("s1ap: PDN SendDSR failed",
			zap.Uint32("mme_ue_id", mmeID),
			zap.String("apn", apn),
			zap.Error(err))
	}
}

func (s *Server) buildDeleteSessionRequest(sgwAddr string, sgwcTEID uint32, ebi uint8, localS11TEID uint32, ulitac uint16, ecgieci uint32) *gtpv2.DeleteSessionRequest {
	req := &gtpv2.DeleteSessionRequest{
		SGWAddress:          sgwAddr,
		SGWC_TEID:           sgwcTEID,
		EBI:                 ebi,
		LocalS11TEID:        localS11TEID,
		LocalS11IP:          net.IP(s.s11LocalIP),
		IncludeIndicationOI: true,
	}
	if ulitac != 0 || ecgieci != 0 {
		req.IncludeULI = true
		req.ULIPLMN = s.buildPLMN()
		req.ULITAC = ulitac
		req.ULIECI = ecgieci
		req.IncludeULITimestamp = true
		req.ULITimestamp = uint32(time.Now().UTC().Unix()) + 2208988800
	}
	return req
}

// buildPLMN builds the 3-byte PLMN BCD from the NF config (MCC+MNC).
func (s *Server) buildPLMN() [3]byte {
	mcc := s.nfCfg.MCC
	mnc := s.nfCfg.MNC
	var plmn [3]byte
	if len(mcc) == 3 && len(mnc) >= 2 {
		// byte 0: MCC digit 2 | MCC digit 1
		// byte 1: MNC digit 3 (0xF if 2-digit MNC) | MCC digit 3
		// byte 2: MNC digit 2 | MNC digit 1
		plmn[0] = (digit(mcc[1]) << 4) | digit(mcc[0])
		if len(mnc) == 2 {
			plmn[1] = 0xF0 | digit(mcc[2])
		} else {
			plmn[1] = (digit(mnc[2]) << 4) | digit(mcc[2])
		}
		plmn[2] = (digit(mnc[1]) << 4) | digit(mnc[0])
	}
	return plmn
}

func (s *Server) apnForNAS(apn string) string {
	apn = strings.TrimSpace(apn)
	if apn == "" {
		return apn
	}
	apn = strings.TrimSuffix(apn, ".")
	// A short IMS service selection is encoded as its canonical network APN.
	// Keep already-qualified APNs intact and derive the PLMN from configuration.
	if strings.EqualFold(apn, "ims") && s.nfCfg.MCC != "" && s.nfCfg.MNC != "" {
		mnc := strings.TrimSpace(s.nfCfg.MNC)
		mcc := strings.TrimSpace(s.nfCfg.MCC)
		for len(mnc) < 3 {
			mnc = "0" + mnc
		}
		for len(mcc) < 3 {
			mcc = "0" + mcc
		}
		return "ims.mnc" + mnc + ".mcc" + mcc + ".gprs"
	}
	return apn
}

// apnForIMSDefaultBearerNAS is presentation-only. Internal APN state remains
// normalized ("ims") for subscription, DNS, and session correlation, while
// the default IMS bearer APN IE retains the Cisco-compatible label case.
func (s *Server) apnForIMSDefaultBearerNAS(apn string) string {
	canonical := s.apnForNAS(apn)
	if strings.EqualFold(strings.TrimSpace(apn), "ims") && strings.HasPrefix(strings.ToLower(canonical), "ims.") {
		return "IMS" + canonical[3:]
	}
	return canonical
}

func logAssignedGUTI(log *zap.Logger, msg string, mmeUEID uint32, imsi string, guti *emm.GUTI) {
	if guti == nil {
		return
	}
	log.Info(msg,
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.String("guti_plmn_hex", hex.EncodeToString(guti.PLMN[:])),
		zap.Uint16("mmegi", guti.MMEGI),
		zap.Uint8("mmec", guti.MMEC),
		zap.Uint32("mtmsi", guti.MTMSI),
		zap.String("full_guti_lookup_key", uecontext.SerialiseGUTI(guti)))
}

// attachAcceptRegistration uses the completed, per-UE registration outcome
// rather than temporary Diameter/SGs peer state. A genuine SGs association
// (real VLR, real LAI) takes priority over SMS in MME (SGd).
//
// attachAcceptRegistration returns the Attach result, Additional update
// result, LAI, VLR TMSI and, for an "EPS only" answer to a combined attach
// whose SGs Location Update failed, the EMM cause (TS 24.301 §5.5.1.3.4.3).
func (s *Server) attachAcceptRegistration(ue *uecontext.Context, attachType uint8, smsState uecontext.SMSRegistrationState) (uint8, *uint8, *emm.LAI, *uint32, *uint8) {
	if attachType != emm.AttachTypeCombinedEPSAndIMSI {
		return emm.AttachTypeEPSOnly, nil, nil, nil, nil
	}
	ue.Lock()
	sgsAssociated := ue.SGsState == uecontext.SGsUEAssociated
	sgsLAI := ue.SGsLAI
	pendingTMSI := ue.SGsPendingNewTMSI
	failCause := ue.SGsLUFailCause
	requestedSMSOnly := ue.RequestedSMSOnly
	ue.Unlock()
	if s.sgsCfg.Enabled && sgsAssociated && sgsLAI != nil {
		return emm.AttachTypeCombinedEPSAndIMSI, s.sgsAdditionalUpdateResult(requestedSMSOnly), sgsLAI, pendingTMSI, nil
	}
	if s.sgdCfg.Enabled && smsState == uecontext.SMSRegistrationRegistered {
		smsOnly, lai := s.smsInMMEResult(ue)
		return emm.AttachTypeCombinedEPSAndIMSI, smsOnly, lai, nil, nil
	}
	if s.sgsCfg.Enabled && failCause != 0 {
		return emm.AttachTypeEPSOnly, nil, nil, nil, &failCause
	}
	return emm.AttachTypeEPSOnly, nil, nil, nil, nil
}

// sgsAdditionalUpdateResult is the Additional update result for a UE with an SGs
// association: "SMS only" when the UE asked for that, or when sgs.smsonly rules out
// CS Fallback (TS 24.301 §5.5.1.3.4.2, §5.5.3.3.4.2); else none.
func (s *Server) sgsAdditionalUpdateResult(requestedSMSOnly bool) *uint8 {
	if !requestedSMSOnly && !s.sgsCfg.SMSOnly {
		return nil
	}
	v := emm.AdditionalUpdateResultSMSOnly
	return &v
}

// smsInMMEResult is what a UE gets whose SMS goes over SGd. There is no VLR, so no CS
// Fallback: the network "shall indicate 'SMS only'" and "shall provide a
// non-broadcast LAI" (TS 24.301 §5.5.1.3.4.2, §5.5.3.3.4.2). Without the indication an
// iPhone X tried CS Fallback, and left the network when it was rejected. The LAI has
// the PLMN of the GUTI, else the PLMN of the CS domain would have to be an
// equivalent PLMN (same clauses). No TMSI is needed for SMS in MME.
func (s *Server) smsInMMEResult(ue *uecontext.Context) (*uint8, *emm.LAI) {
	v := emm.AdditionalUpdateResultSMSOnly
	ue.Lock()
	defer ue.Unlock()
	switch {
	case ue.GUTI != nil:
		return &v, &emm.LAI{PLMN: ue.GUTI.PLMN, LAC: s.sgdCfg.NonBroadcastLAC}
	case ue.TAI != nil:
		return &v, &emm.LAI{PLMN: ue.TAI.PLMN, LAC: s.sgdCfg.NonBroadcastLAC}
	}
	return &v, nil
}

// deferAttachAcceptForSGsLocationUpdate starts the SGs Location Update of a
// combined attach and parks the Attach Accept until its outcome is known:
// TS 29.118 §5.2.2.3 requires the MME to wait for the VLR before answering
// the UE. It returns true when the caller must stop; the Accept is then
// built by re-running HandleCSRResult once the LU is accepted, rejected or
// times out.
func (s *Server) deferAttachAcceptForSGsLocationUpdate(ue *uecontext.Context, mmeUEID uint32, resp *gtpv2.CreateSessionResponse, log *zap.Logger) bool {
	ue.Lock()
	if ue.AttachSGsLUDone {
		ue.Unlock()
		return false
	}
	ue.AttachSGsLUDone = true
	combined := ue.AttachType == emm.AttachTypeCombinedEPSAndIMSI
	smsOnly := ue.RequestedSMSOnly
	ue.Unlock()
	started := s.startSGsLocationUpdate(ue, combined, smsOnly, sgsap.EPSLocationUpdateTypeIMSIAttach, func() {
		s.HandleCSRResult(mmeUEID, resp, nil)
	})
	if started {
		log.Info("s1ap: Attach Accept deferred until SGs Location Update outcome", zap.Uint32("mme_ue_id", mmeUEID))
	}
	return started
}

// epsNetworkFeatureSupport builds the EPS Network Feature Support IE for
// Attach/TAU Accept. RestrictDCNR is only set when the UE itself declared
// DCNR support (TS 24.301 §9.9.3.12A: "If the UE indicates support for dual
// connectivity with NR... and the MME decides to restrict... the MME shall
// set the RestrictDCNR bit"), gated on the HSS's Access-Restriction-Data
// bit 8 (NR as secondary RAT in E-UTRAN not allowed).
func (s *Server) epsNetworkFeatureSupport(ue *uecontext.Context) *emm.EPSNetworkFeatureSupport {
	imsVoPS := s.nasCfg.EPSNetworkFeatureSupport.IMSVoiceOverPS
	restrictDCNR := !ue.LTEAccessRestricted() && ue.DCNRSupported() && ue.AccessRestrictionData.NRAsSecondaryRATInEUTRANNotAllowed()
	if !imsVoPS && !restrictDCNR {
		return nil
	}
	return &emm.EPSNetworkFeatureSupport{
		IMSVoiceOverPSSessionInS1Mode: imsVoPS,
		RestrictDCNR:                  restrictDCNR,
	}
}

func encodeFeatureSupportForLog(support *emm.EPSNetworkFeatureSupport) []byte {
	if support == nil {
		return nil
	}
	return emm.EncodeEPSNetworkFeatureSupport(*support)
}

func (s *Server) nasEMMTimers(ue *uecontext.Context) (t3412 uint8, t3402 *uint8, t3423 *uint8, err error) {
	timers := s.nasCfg.Timers
	if timers.T3412 <= 0 {
		timers.T3402 = nastimer.DefaultT3402
		timers.T3396 = nastimer.DefaultT3396
		timers.T3412 = nastimer.DefaultT3412
		timers.T3423 = nastimer.DefaultT3423
	}
	// TS 29.272 §5.2.1.1: for a non-roaming subscriber, if the HSS sent
	// Subscribed-Periodic-RAU-TAU-Timer, the MME shall allocate that value
	// as the UE's periodic TAU timer instead of the locally configured one.
	ue.Lock()
	isRoaming := ue.Roaming.IsRoaming
	subscribedT3412 := ue.SubscribedPeriodicRAUTAUTimer
	ue.Unlock()
	if !isRoaming && subscribedT3412 > 0 {
		if encoded, encErr := nastimer.EncodeGPRSTimer(int(subscribedT3412)); encErr == nil {
			t3412 = encoded
		} else {
			s.log.Warn("s1ap: HSS-subscribed T3412 value not encodable, falling back to configured default",
				zap.Uint32("subscribed_seconds", subscribedT3412), zap.Error(encErr))
			t3412, err = nastimer.EncodeGPRSTimer(timers.T3412)
		}
	} else {
		t3412, err = nastimer.EncodeGPRSTimer(timers.T3412)
	}
	if err != nil {
		return 0, nil, nil, fmt.Errorf("t3412: %w", err)
	}
	if timers.T3402 > 0 {
		value, convErr := nastimer.EncodeGPRSTimer(timers.T3402)
		if convErr != nil {
			return 0, nil, nil, fmt.Errorf("t3402: %w", convErr)
		}
		t3402 = &value
	}
	if timers.T3423 > 0 {
		value, convErr := nastimer.EncodeGPRSTimer(timers.T3423)
		if convErr != nil {
			return 0, nil, nil, fmt.Errorf("t3423: %w", convErr)
		}
		t3423 = &value
	}
	return t3412, t3402, t3423, nil
}

func (s *Server) esmBackoffTimer() (*uint8, error) {
	t3396 := s.nasCfg.Timers.T3396
	if s.nasCfg.Timers.T3412 <= 0 {
		t3396 = nastimer.DefaultT3396
	}
	if t3396 <= 0 {
		return nil, nil
	}
	value, err := nastimer.EncodeGPRSTimer3(t3396)
	if err != nil {
		return nil, fmt.Errorf("t3396: %w", err)
	}
	return &value, nil
}

func subscriberAPNNames(profile *gateway.SubscriberProfile) []string {
	if profile == nil || len(profile.APNs) == 0 {
		return nil
	}
	names := make([]string, 0, len(profile.APNs))
	for name := range profile.APNs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func validateDefaultSubscriberPolicy(profile *gateway.SubscriberProfile) []string {
	if profile == nil {
		return []string{"subscriber_profile", "default_apn"}
	}
	cfg := profile.DefaultAPNConfiguration()
	missing := validateSubscriberAPNPolicyConfig(cfg)
	if cfg == nil || strings.TrimSpace(cfg.ServiceSelection) == "" {
		missing = appendMissingField(missing, "default_apn")
	}
	if profile.UEAMBRUp == 0 {
		missing = appendMissingField(missing, "ue_ambr_ul")
	}
	if profile.UEAMBRDown == 0 {
		missing = appendMissingField(missing, "ue_ambr_dl")
	}
	return missing
}

func validateSubscriberAPNPolicy(cfg *uecontext.SubscriberAPNConfig) []string {
	if cfg == nil {
		return []string{"pdn_type", "qci", "arp_priority", "apn_ambr_ul", "apn_ambr_dl"}
	}
	var missing []string
	if cfg.PDNType == 0 {
		missing = append(missing, "pdn_type")
	}
	if cfg.QCI == 0 {
		missing = append(missing, "qci")
	}
	if cfg.ARPPriority == 0 {
		missing = append(missing, "arp_priority")
	}
	if cfg.APNAMBRUp == 0 {
		missing = append(missing, "apn_ambr_ul")
	}
	if cfg.APNAMBRDown == 0 {
		missing = append(missing, "apn_ambr_dl")
	}
	return missing
}

func validateSubscriberAPNPolicyConfig(cfg *gateway.APNConfiguration) []string {
	if cfg == nil {
		return validateSubscriberAPNPolicy(nil)
	}
	apnCfg := uecontext.SubscriberAPNConfig{
		ServiceSelection:        cfg.ServiceSelection,
		PDNType:                 cfg.PDNType,
		PDNTypePolicy:           cfg.PDNTypePolicy,
		QCI:                     cfg.QCI,
		ARPPriority:             cfg.ARPPriority,
		PreemptionCapability:    cfg.PreemptionCapability,
		PreemptionVulnerability: cfg.PreemptionVulnerability,
		APNAMBRDown:             cfg.APNAMBRDown,
		APNAMBRUp:               cfg.APNAMBRUp,
	}
	return validateSubscriberAPNPolicy(&apnCfg)
}

func appendMissingField(fields []string, field string) []string {
	for _, existing := range fields {
		if existing == field {
			return fields
		}
	}
	return append(fields, field)
}

func subscriberPDNType(cfg *uecontext.SubscriberAPNConfig, fallback uint8) uint8 {
	if cfg != nil && cfg.PDNType != 0 {
		return cfg.PDNType
	}
	if fallback != 0 {
		return fallback
	}
	return gtpv2.PDNTypeIPv4
}

func subscriberBearerQCI(cfg *uecontext.SubscriberAPNConfig, apn string) uint8 {
	if cfg != nil && cfg.QCI != 0 {
		return cfg.QCI
	}
	return 0
}

func subscriberARPProfile(cfg *uecontext.SubscriberAPNConfig) (uint8, bool, bool) {
	if cfg != nil && cfg.ARPPriority != 0 {
		return cfg.ARPPriority, cfg.PreemptionCapability, cfg.PreemptionVulnerability
	}
	return 8, false, true
}

func subscriberAPNAMBR(cfg *uecontext.SubscriberAPNConfig) (uint32, uint32) {
	if cfg != nil && (cfg.APNAMBRUp != 0 || cfg.APNAMBRDown != 0) {
		return cfg.APNAMBRUp, cfg.APNAMBRDown
	}
	return 100_000, 100_000
}

func subscriberUEAMBR(ue *uecontext.Context) (uint64, uint64, error) {
	if ue == nil {
		return 0, 0, fmt.Errorf("s1ap: missing UE context for UE AMBR")
	}
	effective := effectiveUEAMBR(ue)
	downlink := effective.Downlink
	uplink := effective.Uplink
	if downlink == 0 || uplink == 0 {
		return 0, 0, fmt.Errorf("s1ap: missing UE AMBR in UE context (down=%d up=%d)", downlink, uplink)
	}
	return downlink, uplink, nil
}

func (s *Server) allocateAttachGUTI(log *zap.Logger) (*emm.GUTI, error) {
	if s.gutiAlloc == nil {
		return nil, fmt.Errorf("s1ap: GUTI allocator unavailable")
	}
	guti, err := s.gutiAlloc.AllocateUnique(func(g *emm.GUTI) bool {
		_, ok := s.ueManager.GetByGUTI(uecontext.SerialiseGUTI(g))
		return ok
	})
	if err != nil {
		log.Warn("s1ap: GUTI allocation failed",
			zap.Error(err),
			zap.String("allocation_source", "random-unique"))
		return nil, err
	}
	log.Debug("s1ap: GUTI allocated",
		zap.String("allocated_guti", uecontext.SerialiseGUTI(guti)),
		zap.Uint32("mtmsi", guti.MTMSI),
		zap.String("allocation_source", "random-unique"),
		zap.String("collision_checks", "active-guti-index"))
	return guti, nil
}

func digit(b byte) byte {
	if b >= '0' && b <= '9' {
		return b - '0'
	}
	return 0
}

// unused ensures imports used only in noop path are not flagged.
var _ = fmt.Sprintf

// sendDownlinkNASTransport sends a plain (not-yet-security-wrapped) NAS PDU via DL NAS Transport.
func (s *Server) sendDownlinkNASTransport(enbAddr string, mmeUEID, enbUEID uint32, nasPDU []byte) error {
	if len(nasPDU) > 0 {
		secHdr, pd, _ := emm.DecodeSecurityHeader(nasPDU)
		s.log.Debug("s1ap: sending downlink NAS",
			zap.String("direction", "downlink"),
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.Uint32("enb_ue_id", enbUEID),
			zap.Uint8("sec_hdr", secHdr),
			zap.Uint8("pd", pd),
			zap.Int("nas_len", len(nasPDU)))
	}
	// The UE's current binding is the given route: use the normal path, which
	// also refreshes the Handover Restriction List.
	if enbAddr == "" || enbUEID == 0 || s.ueBoundTo(mmeUEID, enbAddr, enbUEID) {
		return s.SendDownlinkNAS(mmeUEID, nasPDU)
	}
	// Otherwise send on the route the caller named: a connection that is not
	// (or no longer) the UE's binding, or whose context is already gone, e.g.
	// a reject for a losing duplicate connection.
	ieList := []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeMMEUEApID(mmeUEID)},
		{ID: pdu.IEENBS1APID, Criticality: aper.CriticalityReject, Value: ies.EncodeENBUEApID(enbUEID)},
		{ID: pdu.IENAS_PDU, Criticality: aper.CriticalityReject, Value: ies.EncodeNASPDU(nasPDU)},
	}
	return s.sendToAddr(enbAddr, pdu.BuildInitiatingMessage(pdu.ProcDownlinkNASTransport, aper.CriticalityIgnore, ieList))
}

// ueBoundTo reports whether mmeUEID names a live context whose current S1
// binding is enbAddr/enbUEID.
func (s *Server) ueBoundTo(mmeUEID uint32, enbAddr string, enbUEID uint32) bool {
	ue, ok := s.ueManager.GetByMMEID(mmeUEID)
	if !ok {
		return false
	}
	ue.Lock()
	defer ue.Unlock()
	return ue.ENBGlobalID == enbAddr && ue.ENBS1APID == enbUEID
}

// algName converts a numeric algorithm ID to a name for PreferredAlgorithm.
func intAlgNames(cap emm.UENetworkCapability) []string {
	return cap.SupportedIntegrityAlgs()
}

func encAlgNames(cap emm.UENetworkCapability) []string {
	return cap.SupportedCipheringAlgs()
}

// attachHandoverIndication decides whether the attach Create Session Request
// carries Handover Indication. TS 23.401 §5.3.2.1 step 12: for request type
// "handover" the MME uses the PDN GW of the APN the UE provided, or of the
// default APN when the UE provided none. The attach PDN uses the UE's APN
// when subscribed (attachPDNAPNLocked); when the UE's APN had to be replaced
// by the default APN, HI is withheld and guard says why: HI to that PGW
// would ask it to keep an address of a different PDN connection.
func attachHandoverIndication(requestType uint8, requestedAPN, attachAPN string) (hi bool, guard string) {
	if !handoverIndicationForRequestType(requestType) {
		return false, ""
	}
	if requestedAPN != "" && !strings.EqualFold(requestedAPN, attachAPN) {
		return false, "requested_apn_not_subscribed"
	}
	return true, ""
}
