package s6a

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

// handleCLR processes a Cancel-Location-Request from the HSS.
// The HSS sends this when the subscriber is deregistered or moved.
func (h *Handlers) handleCLR(c diam.Conn, m *diam.Message) {
	type CLR struct {
		SessionID        string                    `avp:"Session-Id"`
		AuthSessionState int32                     `avp:"Auth-Session-State"`
		OriginHost       datatype.DiameterIdentity `avp:"Origin-Host"`
		OriginRealm      datatype.DiameterIdentity `avp:"Origin-Realm"`
		UserName         string                    `avp:"User-Name"`
		CancellationType int32                     `avp:"Cancellation-Type"`
	}

	var clr CLR
	if err := m.Unmarshal(&clr); err != nil {
		h.log.Warn("s6a: CLR unmarshal error", zap.Error(err))
		return
	}

	h.log.Info("s6a: CLR received",
		zap.String("imsi", clr.UserName),
		zap.Int32("cancellation_type", clr.CancellationType))
	metrics.S6aRequestsTotal.WithLabelValues("CLR", "received").Inc()

	// Send Cancel-Location-Answer
	a := m.Answer(diam.Success)
	a.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(clr.SessionID)))
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginHost))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginRealm))
	a.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(clr.AuthSessionState))
	if _, err := a.WriteTo(c); err != nil {
		h.log.Warn("s6a: CLA write error", zap.Error(err))
		return
	}
	metrics.S6aRequestsTotal.WithLabelValues("CLA", "sent").Inc()

	// Initiate network-triggered detach if UE is attached
	if clr.UserName != "" {
		if ue, ok := h.ueManager.GetByIMSI(clr.UserName); ok {
			ue.Lock()
			mmeUEID := ue.MMEUES1APID
			wasRegistered := ue.EMMState == emm.StateRegistered
			ue.Unlock()
			h.log.Info("s6a: CLR: UE found, triggering detach",
				zap.String("imsi", clr.UserName),
				zap.Uint32("mme_ue_id", mmeUEID))
			// Clean up S-GW session and S1AP resources.
			if h.detachFn != nil {
				h.detachFn(ue)
			}
			h.ueManager.Remove(ue)
			if wasRegistered {
				metrics.AttachedUEs.Dec()
			}
		}
	}
}

// handleIDR processes an Insert-Subscriber-Data-Request from the HSS.
func (h *Handlers) handleIDR(c diam.Conn, m *diam.Message) {
	type SubscriptionData struct {
		AccessRestrictionData        uint32                 `avp:"Access-Restriction-Data"`
		RegionalSubscriptionZoneCode []datatype.OctetString `avp:"Regional-Subscription-Zone-Code"`
		APNConfigurationProfile      apnProfileAVP          `avp:"APN-Configuration-Profile"`
	}
	type IDR struct {
		SessionID        string                    `avp:"Session-Id"`
		AuthSessionState int32                     `avp:"Auth-Session-State"`
		OriginHost       datatype.DiameterIdentity `avp:"Origin-Host"`
		OriginRealm      datatype.DiameterIdentity `avp:"Origin-Realm"`
		UserName         string                    `avp:"User-Name"`
		SubscriptionData SubscriptionData          `avp:"Subscription-Data"`
	}

	var idr IDR
	if err := m.Unmarshal(&idr); err != nil {
		h.log.Warn("s6a: IDR unmarshal error", zap.Error(err))
		return
	}

	h.log.Info("s6a: IDR received",
		zap.String("imsi", idr.UserName),
		zap.Uint32("access_restriction_data", idr.SubscriptionData.AccessRestrictionData))
	metrics.S6aRequestsTotal.WithLabelValues("IDR", "received").Inc()

	// Send Insert-Subscriber-Data-Answer
	a := m.Answer(diam.Success)
	a.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(idr.SessionID)))
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginHost))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginRealm))
	a.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(idr.AuthSessionState))
	if _, err := a.WriteTo(c); err != nil {
		h.log.Warn("s6a: IDA write error", zap.Error(err))
	}
	metrics.S6aRequestsTotal.WithLabelValues("IDA", "sent").Inc()

	// TS 29.272 §3.2: on receiving Access-Restriction-Data, the MME shall
	// replace stored information rather than merge it. If the attached UE is
	// now WB-E-UTRAN-restricted, it may no longer remain on E-UTRAN.
	if idr.UserName == "" {
		return
	}
	restriction := gateway.AccessRestrictionData(idr.SubscriptionData.AccessRestrictionData)
	ue, ok := h.ueManager.GetByIMSI(idr.UserName)
	if !ok {
		return
	}
	regionalZoneCodes := make([][]byte, 0, len(idr.SubscriptionData.RegionalSubscriptionZoneCode))
	for _, zc := range idr.SubscriptionData.RegionalSubscriptionZoneCode {
		regionalZoneCodes = append(regionalZoneCodes, []byte(zc))
	}
	ue.Lock()
	ue.AccessRestrictionData = restriction
	// Regional-Subscription-Zone-Code: stored only, no enforcement (see
	// docs — no standardized zone-code-to-TAC mapping exists to act on it).
	ue.RegionalSubscriptionZoneCodes = regionalZoneCodes
	apnProfile := idr.SubscriptionData.APNConfigurationProfile
	// TS 29.272 §5.2.2.1.2: APN-Configuration-Profile updates the stored APN
	// configurations (e.g. a PDN GW identity learned over SWx) for later PDN
	// connectivity requests; existing PDN connections are not touched. An
	// APN-Configuration-Profile holds at least one APN-Configuration, so none
	// means the AVP was absent and the stored configurations stay.
	var apnUpdated []string
	if len(apnProfile.APNConfiguration) > 0 {
		received := uecontext.SubscriberAPNConfigsFromProfile(&gateway.SubscriberProfile{APNs: apnProfile.apnConfigurations()})
		ue.SubscriberAPNConfigs = uecontext.MergeSubscriberAPNConfigs(ue.SubscriberAPNConfigs, received,
			apnProfile.AllAPNConfigurationsIncluded == allAPNConfigurationsIncluded)
		ue.SubscriberAPNs = uecontext.SubscriberAPNNames(ue.SubscriberAPNConfigs)
		apnUpdated = uecontext.SubscriberAPNNames(received)
		for _, name := range apnUpdated {
			cfg := received[name]
			fields := []zap.Field{
				zap.String("imsi", idr.UserName),
				zap.String("apn", name),
				zap.Uint32("context_id", cfg.ContextIdentifier),
				zap.String("mip_home_agent_host", cfg.MIPHomeAgentHost),
			}
			if len(cfg.MIPHomeAgentAddress) > 0 {
				fields = append(fields, zap.String("mip_home_agent_addr", cfg.MIPHomeAgentAddress.String()))
			}
			if cfg.PDNGWAllocationType != nil {
				fields = append(fields, zap.Int32("pdn_gw_allocation_type", *cfg.PDNGWAllocationType))
			}
			h.log.Info("s6a: IDR APN profile stored", fields...)
		}
	}
	subscribedAPNs := append([]string(nil), ue.SubscriberAPNs...)
	mmeUEID := ue.MMEUES1APID
	wasRegistered := ue.EMMState == emm.StateRegistered
	restricted := ue.LTEAccessRestricted()
	ue.Unlock()
	if len(apnUpdated) > 0 {
		h.log.Info("s6a: IDR applied APN-Configuration-Profile",
			zap.String("imsi", idr.UserName),
			zap.Bool("all_apn_configurations_included", apnProfile.AllAPNConfigurationsIncluded == allAPNConfigurationsIncluded),
			zap.Strings("updated_apns", apnUpdated),
			zap.Strings("subscribed_apns", subscribedAPNs))
	}
	if !restricted {
		return
	}
	h.log.Info("s6a: IDR: UE now WB-E-UTRAN restricted, triggering detach",
		zap.String("imsi", idr.UserName),
		zap.Uint32("mme_ue_id", mmeUEID))
	if h.detachFn != nil {
		h.detachFn(ue)
	}
	h.ueManager.Remove(ue)
	if wasRegistered {
		metrics.AttachedUEs.Dec()
	}
}
