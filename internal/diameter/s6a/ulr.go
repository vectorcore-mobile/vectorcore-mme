package s6a

import (
	"encoding/hex"
	"fmt"
	"net"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/roaming"
)

// SendULR sends an Update-Location-Request to the HSS.
// The result arrives asynchronously via handleULA → nas.HandleULAResult.
func (h *Handlers) SendULR(imsi string, plmn [3]byte, mmeUEID uint32) error {
	destinationRealm := h.diameterCfg.OriginRealm
	selected, err := h.selectPeer(destinationRealm)
	if err != nil {
		return err
	}

	sid := h.newSessionID(imsi)
	h.pendingULR.Store(sid, mmeUEID)
	if h.sgdCfg.Enabled && h.sgdCfg.SubscribeEPSOnlyAttach {
		if receiver, ok := h.nas.(interface{ HandleSMSRegistrationPending(uint32) }); ok {
			receiver.HandleSMSRegistrationPending(mmeUEID)
		}
	}

	m := h.buildULR(sid, imsi, plmn, selected.DestinationHost, destinationRealm)

	if _, err := m.WriteTo(selected.Connection); err != nil {
		h.pendingULR.Delete(sid)
		h.reportTransactionFailure(selected)
		return fmt.Errorf("s6a: ULR write: %w", err)
	}

	metrics.S6aRequestsTotal.WithLabelValues("ULR", "sent").Inc()
	h.log.Info("s6a: ULR sent",
		zap.String("imsi", imsi),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("visited_plmn_id_hex", hex.EncodeToString(plmn[:])))
	return nil
}

// SendULRToHSS sends ULR with the verified HSS destination selected during
// identity classification, rather than deriving either identity from MME config.
func (h *Handlers) SendULRToHSS(req roaming.S6aRequest, mmeUEID uint32) error {
	encoded, err := security.EncodePLMN(req.VisitedPLMN.MCC, req.VisitedPLMN.MNC)
	if err != nil {
		return fmt.Errorf("s6a: encode visited PLMN: %w", err)
	}
	var visited [3]byte
	copy(visited[:], encoded)
	selected, err := h.selectPeer(req.DestinationRealm)
	if err != nil {
		return fmt.Errorf("s6a: route ULR for %s: %w", req.DestinationRealm, err)
	}
	sid := h.newSessionID(req.SubscriberIMSI)
	h.pendingULR.Store(sid, mmeUEID)
	if h.sgdCfg.Enabled && h.sgdCfg.SubscribeEPSOnlyAttach {
		if receiver, ok := h.nas.(interface{ HandleSMSRegistrationPending(uint32) }); ok {
			receiver.HandleSMSRegistrationPending(mmeUEID)
		}
	}
	destHost := req.DestinationHost
	if destHost == "" && req.DestinationRealm == h.diameterCfg.OriginRealm {
		destHost = selected.DestinationHost
	}
	m := h.buildULR(sid, req.SubscriberIMSI, visited, destHost, req.DestinationRealm)
	if _, err := m.WriteTo(selected.Connection); err != nil {
		h.pendingULR.Delete(sid)
		h.reportTransactionFailure(selected)
		return fmt.Errorf("s6a: ULR write: %w", err)
	}
	metrics.S6aRequestsTotal.WithLabelValues("ULR", "sent").Inc()
	h.log.Info("s6a: ULR sent", zap.Uint32("mme_ue_id", mmeUEID), zap.String("destination_realm", req.DestinationRealm), zap.String("visited_plmn_id_hex", hex.EncodeToString(visited[:])))
	return nil
}

func (h *Handlers) buildULR(sessionID, imsi string, plmn [3]byte, destHost, destRealm string) *diam.Message {
	m := diam.NewRequest(diam.UpdateLocation, appIDS6a, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sessionID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginRealm))
	h.addDestinationRouting(m, destHost, destRealm)
	m.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	m.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1)) // NO_STATE_MAINTAINED
	m.NewAVP(avp.RATType, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Enumerated(ratTypeEUTRAN))
	m.NewAVP(avp.ULRFlags, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Unsigned32(h.cfg.ULR.Flags))
	m.NewAVP(avp.VisitedPLMNID, avp.Vbit|avp.Mbit, vendor3GPP, datatype.OctetString(plmn[:]))
	if h.sgdCfg.Enabled && h.sgdCfg.SubscribeEPSOnlyAttach {
		// TS 29.272: request SMS registration in the normal ULR, advertise the
		// SMS-in-MME feature, and carry the MME's E.164 number in TBCD.
		flags := h.cfg.ULR.Flags | (1 << 7) // SMS-Only-Indication
		for _, a := range m.AVP {
			if a.Code == avp.ULRFlags && a.VendorID == vendor3GPP {
				a.Data = datatype.Unsigned32(flags)
			}
		}
		mmeNumber, err := config.EncodeTBCD(h.sgdCfg.MMENumberForMTSMS)
		if err == nil {
			m.NewAVP(1645, avp.Vbit, vendor3GPP, datatype.OctetString(mmeNumber)) // MME-Number-for-MT-SMS
			m.NewAVP(1648, avp.Vbit, vendor3GPP, datatype.Enumerated(0))          // SMS_REGISTRATION_REQUIRED
		}
		m.AddAVP(diam.NewAVP(avp.SupportedFeatures, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Vbit, vendor3GPP, datatype.Unsigned32(vendor3GPP)),
			diam.NewAVP(avp.FeatureListID, avp.Vbit, vendor3GPP, datatype.Unsigned32(2)),
			diam.NewAVP(avp.FeatureList, avp.Vbit, vendor3GPP, datatype.Unsigned32(1)),
		}}))
	}
	return m
}

// S6a APN-Configuration-Profile AVPs (TS 29.272 §7.3.34, §7.3.35), shared by
// the ULA and the IDR.
type mipHomeAgentHostAVP struct {
	DestinationRealm datatype.DiameterIdentity `avp:"Destination-Realm"`
	DestinationHost  datatype.DiameterIdentity `avp:"Destination-Host"`
}

type mip6AgentInfoAVP struct {
	MIPHomeAgentAddress []datatype.Address  `avp:"MIP-Home-Agent-Address"`
	MIPHomeAgentHost    mipHomeAgentHostAVP `avp:"MIP-Home-Agent-Host"`
}

type ambrAVP struct {
	MaxRequestedBandwidthDL uint32 `avp:"Max-Requested-Bandwidth-DL"`
	MaxRequestedBandwidthUL uint32 `avp:"Max-Requested-Bandwidth-UL"`
}

type allocationRetentionPriorityAVP struct {
	PriorityLevel           uint32 `avp:"Priority-Level"`
	PreemptionCapability    int32  `avp:"Pre-emption-Capability"`
	PreemptionVulnerability int32  `avp:"Pre-emption-Vulnerability"`
}

type epsSubscribedQoSProfileAVP struct {
	QoSClassIdentifier          int32                          `avp:"QoS-Class-Identifier"`
	AllocationRetentionPriority allocationRetentionPriorityAVP `avp:"Allocation-Retention-Priority"`
}

type apnConfigAVP struct {
	ContextIdentifier       uint32                     `avp:"Context-Identifier"`
	ServiceSelection        string                     `avp:"Service-Selection"`
	MIP6AgentInfo           mip6AgentInfoAVP           `avp:"MIP6-Agent-Info"`
	PDNGWAllocationType     *int32                     `avp:"PDN-GW-Allocation-Type"` // nil: AVP absent
	PDNType                 int32                      `avp:"PDN-Type"`
	EPSSubscribedQoSProfile epsSubscribedQoSProfileAVP `avp:"EPS-Subscribed-QoS-Profile"`
	AMBR                    ambrAVP                    `avp:"AMBR"`
	APNOIReplacement        string                     `avp:"APN-OI-Replacement"`
}

type apnProfileAVP struct {
	ContextIdentifier            uint32         `avp:"Context-Identifier"`
	AllAPNConfigurationsIncluded int32          `avp:"All-APN-Configurations-Included-Indicator"`
	APNConfiguration             []apnConfigAVP `avp:"APN-Configuration"`
}

// mipHomeAgentAddresses keeps every MIP-Home-Agent-Address (one IPv4 and/or
// one IPv6 address, TS 29.272 §7.3.45), dropping values that are not an IP
// address; the PGW selection picks the family.
func mipHomeAgentAddresses(addrs []datatype.Address) []net.IP {
	var out []net.IP
	for _, a := range addrs {
		if len(a) == net.IPv4len || len(a) == net.IPv6len {
			out = append(out, append(net.IP(nil), a...))
		}
	}
	return out
}

// mip6AgentInfoLogFields describes MIP6-Agent-Info for the APN profile logs.
func mip6AgentInfoLogFields(addrs []net.IP, host, realm string) []zap.Field {
	var fields []zap.Field
	if host != "" {
		fields = append(fields, zap.String("mip_home_agent_host", host))
	}
	if realm != "" {
		fields = append(fields, zap.String("mip_home_agent_realm", realm))
	}
	if len(addrs) > 0 {
		s := make([]string, len(addrs))
		for i, ip := range addrs {
			s[i] = ip.String()
		}
		fields = append(fields, zap.Strings("mip_home_agent_addr", s))
	}
	return fields
}

// All-APN-Configurations-Included-Indicator (TS 29.272 §7.3.33).
const (
	allAPNConfigurationsIncluded           int32 = 0
	modifiedAddedAPNConfigurationsIncluded int32 = 1
)

// apnConfigurations converts the profile's APN-Configurations, keyed by
// Service-Selection; entries without an APN are skipped.
func (p apnProfileAVP) apnConfigurations() map[string]gateway.APNConfiguration {
	out := make(map[string]gateway.APNConfiguration, len(p.APNConfiguration))
	for _, selected := range p.APNConfiguration {
		cfg := gateway.APNConfiguration{
			ContextIdentifier:       selected.ContextIdentifier,
			ServiceSelection:        selected.ServiceSelection,
			MIPHomeAgentAddresses:   mipHomeAgentAddresses(selected.MIP6AgentInfo.MIPHomeAgentAddress),
			MIPHomeAgentHost:        string(selected.MIP6AgentInfo.MIPHomeAgentHost.DestinationHost),
			MIPHomeAgentRealm:       string(selected.MIP6AgentInfo.MIPHomeAgentHost.DestinationRealm),
			APNOIReplacement:        selected.APNOIReplacement,
			PDNGWAllocationType:     copyInt32Ptr(selected.PDNGWAllocationType),
			PDNType:                 pdnPolicyDefaultType(uint8(selected.PDNType)),
			PDNTypePolicy:           uint8(selected.PDNType),
			QCI:                     uint8(selected.EPSSubscribedQoSProfile.QoSClassIdentifier),
			ARPPriority:             uint8(selected.EPSSubscribedQoSProfile.AllocationRetentionPriority.PriorityLevel),
			PreemptionCapability:    selected.EPSSubscribedQoSProfile.AllocationRetentionPriority.PreemptionCapability == 0,
			PreemptionVulnerability: selected.EPSSubscribedQoSProfile.AllocationRetentionPriority.PreemptionVulnerability == 0,
			APNAMBRDown:             selected.AMBR.MaxRequestedBandwidthDL,
			APNAMBRUp:               selected.AMBR.MaxRequestedBandwidthUL,
		}
		if cfg.ServiceSelection != "" {
			out[cfg.ServiceSelection] = cfg
		}
	}
	return out
}

// handleULA processes an Update-Location-Answer from the HSS.
func (h *Handlers) handleULA(c diam.Conn, m *diam.Message) {
	type SubscriptionData struct {
		MSISDN                          datatype.OctetString   `avp:"MSISDN"`
		AMBR                            ambrAVP                `avp:"AMBR"`
		APNConfigurationProfile         apnProfileAVP          `avp:"APN-Configuration-Profile"`
		AccessRestrictionData           uint32                 `avp:"Access-Restriction-Data"`
		NetworkAccessMode               int32                  `avp:"Network-Access-Mode"`
		SubscribedPeriodicRAUTAUTimer   uint32                 `avp:"Subscribed-Periodic-RAU-TAU-Timer"`
		SubscriberStatus                int32                  `avp:"Subscriber-Status"`
		OperatorDeterminedBarring       uint32                 `avp:"Operator-Determined-Barring"`
		RATFrequencySelectionPriorityID uint32                 `avp:"RAT-Frequency-Selection-Priority-ID"`
		APNOIReplacement                string                 `avp:"APN-OI-Replacement"`
		MPSPriority                     uint32                 `avp:"MPS-Priority"`
		RegionalSubscriptionZoneCode    []datatype.OctetString `avp:"Regional-Subscription-Zone-Code"`
	}
	type experimentalResult struct {
		ExperimentalResultCode uint32 `avp:"Experimental-Result-Code"`
	}
	type ULA struct {
		SessionID          string             `avp:"Session-Id"`
		ResultCode         uint32             `avp:"Result-Code"`
		ExperimentalResult experimentalResult `avp:"Experimental-Result"`
		ULAFlags           uint32             `avp:"ULA-Flags"`
		SubscriptionData   SubscriptionData   `avp:"Subscription-Data"`
	}

	var ula ULA
	if err := m.Unmarshal(&ula); err != nil {
		h.log.Warn("s6a: ULA unmarshal error", zap.Error(err))
		metrics.S6aRequestsTotal.WithLabelValues("ULA", "error").Inc()
		return
	}

	v, ok := h.pendingULR.LoadAndDelete(ula.SessionID)
	if !ok {
		h.log.Warn("s6a: ULA: no pending ULR for session", zap.String("session", ula.SessionID))
		return
	}
	mmeUEID := v.(uint32)

	metrics.S6aRequestsTotal.WithLabelValues("ULA", "ok").Inc()

	if ula.ResultCode != diam.Success || ula.ExperimentalResult.ExperimentalResultCode != 0 {
		errCode := ula.ResultCode
		if errCode == 0 {
			errCode = ula.ExperimentalResult.ExperimentalResultCode
		}
		h.log.Warn("s6a: ULA failure",
			zap.Uint32("result_code", errCode),
			zap.Uint32("mme_ue_id", mmeUEID))
		h.nas.HandleULAResultWithSubscriberProfile(mmeUEID, "", nil,
			fmt.Errorf("s6a: ULA result code %d", errCode))
		return
	}
	if h.sgdCfg.Enabled && h.sgdCfg.SubscribeEPSOnlyAttach {
		registered := ula.ULAFlags&(1<<1) != 0 // MME-Registered-for-SMS
		if receiver, ok := h.nas.(interface{ HandleSMSRegistrationResult(uint32, bool, string) }); ok {
			cause := ""
			if !registered {
				cause = "hss-not-registered"
			}
			receiver.HandleSMSRegistrationResult(mmeUEID, registered, cause)
		}
	}

	// Decode MSISDN (BCD-encoded OctetString)
	msisdn := decodeMSISDN([]byte(ula.SubscriptionData.MSISDN))

	regionalZoneCodes := make([][]byte, 0, len(ula.SubscriptionData.RegionalSubscriptionZoneCode))
	for _, zc := range ula.SubscriptionData.RegionalSubscriptionZoneCode {
		regionalZoneCodes = append(regionalZoneCodes, []byte(zc))
	}

	profile := &gateway.SubscriberProfile{
		DefaultContextID:                ula.SubscriptionData.APNConfigurationProfile.ContextIdentifier,
		UEAMBRDown:                      ula.SubscriptionData.AMBR.MaxRequestedBandwidthDL,
		UEAMBRUp:                        ula.SubscriptionData.AMBR.MaxRequestedBandwidthUL,
		AccessRestrictionData:           gateway.AccessRestrictionData(ula.SubscriptionData.AccessRestrictionData),
		NetworkAccessMode:               gateway.NetworkAccessMode(ula.SubscriptionData.NetworkAccessMode),
		SubscribedPeriodicRAUTAUTimer:   ula.SubscriptionData.SubscribedPeriodicRAUTAUTimer,
		SubscriberStatus:                gateway.SubscriberStatus(ula.SubscriptionData.SubscriberStatus),
		OperatorDeterminedBarring:       gateway.OperatorDeterminedBarring(ula.SubscriptionData.OperatorDeterminedBarring),
		RATFrequencySelectionPriorityID: ula.SubscriptionData.RATFrequencySelectionPriorityID,
		APNOIReplacement:                ula.SubscriptionData.APNOIReplacement,
		MPSPriority:                     gateway.MPSPriority(ula.SubscriptionData.MPSPriority),
		RegionalSubscriptionZoneCodes:   regionalZoneCodes,
	}
	profile.APNs = ula.SubscriptionData.APNConfigurationProfile.apnConfigurations()
	apnCfg := profile.DefaultAPNConfiguration()
	apn := ""
	if apnCfg != nil {
		apn = apnCfg.ServiceSelection
	}
	apns := make([]string, 0, len(profile.APNs))
	for apnName := range profile.APNs {
		apns = append(apns, apnName)
	}

	h.log.Info("s6a: ULA received",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("msisdn", msisdn),
		zap.Uint32("default_context_id", profile.DefaultContextID),
		zap.Uint32("ue_ambr_dl", profile.UEAMBRDown),
		zap.Uint32("ue_ambr_ul", profile.UEAMBRUp),
		zap.String("apn", apn),
		zap.Strings("subscribed_apns", apns),
		zap.Uint32("access_restriction_data", uint32(profile.AccessRestrictionData)),
		zap.Int32("network_access_mode", int32(profile.NetworkAccessMode)),
		zap.Uint32("subscribed_periodic_rau_tau_timer", profile.SubscribedPeriodicRAUTAUTimer),
		zap.Int32("subscriber_status", int32(profile.SubscriberStatus)),
		zap.Uint32("operator_determined_barring", uint32(profile.OperatorDeterminedBarring)),
		zap.Uint32("rat_frequency_selection_priority_id", profile.RATFrequencySelectionPriorityID),
		zap.String("apn_oi_replacement", profile.APNOIReplacement),
		zap.Uint32("mps_priority", uint32(profile.MPSPriority)),
		zap.Int("regional_subscription_zone_code_count", len(profile.RegionalSubscriptionZoneCodes)))
	for _, apnName := range apns {
		cfg, ok := profile.APNs[apnName]
		if !ok {
			continue
		}
		fields := []zap.Field{
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("apn", cfg.ServiceSelection),
			zap.Uint32("context_id", cfg.ContextIdentifier),
			zap.Uint8("pdn_type", cfg.PDNType),
			zap.Uint8("qci", cfg.QCI),
			zap.Uint8("arp_priority", cfg.ARPPriority),
			zap.Bool("preemption_capability", cfg.PreemptionCapability),
			zap.Bool("preemption_vulnerability", cfg.PreemptionVulnerability),
			zap.Uint32("apn_ambr_dl", cfg.APNAMBRDown),
			zap.Uint32("apn_ambr_ul", cfg.APNAMBRUp),
		}
		fields = append(fields, mip6AgentInfoLogFields(cfg.MIPHomeAgentAddresses, cfg.MIPHomeAgentHost, cfg.MIPHomeAgentRealm)...)
		if cfg.PDNGWAllocationType != nil {
			fields = append(fields, zap.Int32("pdn_gw_allocation_type", *cfg.PDNGWAllocationType))
		}
		h.log.Info("s6a: ULA APN profile", fields...)
	}
	h.nas.HandleULAResultWithSubscriberProfile(mmeUEID, msisdn, profile, nil)
}

// decodeMSISDN decodes an S6a MSISDN AVP value. TS 29.272 defines MSISDN as
// ISDN-AddressString digits encoded in TBCD; it does not include a TON/NPI
// address header byte in this AVP.
func decodeMSISDN(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	digits := make([]byte, 0, len(data)*2)
	for _, b := range data {
		lo := b & 0x0F
		hi := (b >> 4) & 0x0F
		if lo <= 9 {
			digits = append(digits, '0'+lo)
		} else if lo != 0x0F {
			return hex.EncodeToString(data)
		}
		if hi <= 9 {
			digits = append(digits, '0'+hi)
		} else if hi != 0x0F {
			return hex.EncodeToString(data)
		}
	}
	return string(digits)
}

func pdnPolicyDefaultType(policy uint8) uint8 {
	switch policy {
	case 0:
		return 1 // NAS/GTP IPv4
	case 1:
		return 2 // NAS/GTP IPv6
	case 2:
		return 3 // NAS/GTP IPv4v6
	case 3:
		return 1 // IPv4-or-IPv6: default selection is IPv4; request may override
	default:
		return 1
	}
}

func copyInt32Ptr(v *int32) *int32 {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}
