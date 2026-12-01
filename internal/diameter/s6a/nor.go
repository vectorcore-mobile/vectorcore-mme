package s6a

import (
	"context"
	"fmt"
	"net"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/roaming"
)

// Alert-Reason (TS 29.272 §7.3.83, AVP 1434, Enumerated, M/V 10415). go-diameter's
// built-in S6a dictionary lists it in the Notify command but does not define
// the AVP, so it is encoded by code here.
const (
	avpAlertReason uint32 = 1434

	AlertReasonUEPresent         int32 = 0
	AlertReasonUEMemoryAvailable int32 = 1
)

// SendNotifyAlert sends a Notify-Request (TS 29.272 §5.2.5.1) carrying
// Alert-Reason and waits for the Notify-Answer. It returns the NOA result
// code (Result-Code, or Experimental-Result-Code when that is what the HSS
// sent). The HSS uses the alert to clear MNRF/MCEF and alert the SMS-SC.
//
// dest names the subscriber's HSS as chosen at attach (roaming); an empty
// DestinationRealm means the home realm via the selected S6a peer.
func (h *Handlers) SendNotifyAlert(ctx context.Context, dest roaming.S6aRequest, alertReason int32) (uint32, error) {
	return h.sendNOR(ctx, dest, func(m *diam.Message) { addAlertReasonAVP(m, alertReason) },
		zap.Int32("alert_reason", alertReason))
}

func addAlertReasonAVP(m *diam.Message, alertReason int32) {
	m.NewAVP(avpAlertReason, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Enumerated(alertReason))
}

// PGWIdentity is the PDN GW identity reported to the HSS in a Notify-Request
// (TS 29.272 Table 5.2.5.1.1/1, TS 23.401 §5.3.2.1 step 25 / §5.10.2 step
// 15) for a PDN connection whose PGW the MME selected itself.
type PGWIdentity struct {
	// APN is the APN Network Identifier, sent as Service-Selection.
	APN string
	// ContextIdentifier is the ULA Context-Identifier for the APN; 0 omits
	// the AVP (TS 29.272: it is never 0).
	ContextIdentifier uint32
	// Address is the PGW S5/S8 GTP-C address (MIP-Home-Agent-Address).
	Address net.IP
	// Host and Realm form MIP-Home-Agent-Host (Destination-Host and
	// Destination-Realm, RFC 5447); sent only when both are set.
	Host  string
	Realm string
	// VisitedNetworkIdentifier is the PGW's PLMN as
	// "mnc<MNC>.mcc<MCC>.3gppnetwork.org"; TS 29.272 requires it when the
	// identity carries no FQDN.
	VisitedNetworkIdentifier string
}

// SendNotifyPGWIdentity sends a Notify-Request with the PDN GW identity for
// one APN and waits for the Notify-Answer. It returns the NOA result code as
// SendNotifyAlert does. Origin-Host is the one used in the ULR, which the
// HSS checks against the registered serving MME (else 5423).
func (h *Handlers) SendNotifyPGWIdentity(ctx context.Context, dest roaming.S6aRequest, id PGWIdentity) (uint32, error) {
	if id.APN == "" {
		return 0, fmt.Errorf("s6a: NOR PGW identity without APN")
	}
	if id.Address.To4() == nil && id.Address.To16() == nil && (id.Host == "" || id.Realm == "") {
		return 0, fmt.Errorf("s6a: NOR PGW identity without address or host")
	}
	return h.sendNOR(ctx, dest, func(m *diam.Message) { addPGWIdentityAVPs(m, id) },
		zap.String("apn", id.APN),
		zap.String("pgw_address", id.Address.String()),
		zap.String("pgw_host", id.Host))
}

// addPGWIdentityAVPs adds the PGW update AVPs (TS 29.272 Table 5.2.5.1.1/1).
// MIP6-Agent-Info and its children are IETF AVPs (vendor 0, M-bit), as are
// Service-Selection (RFC 5778); Context-Identifier and
// Visited-Network-Identifier are 3GPP AVPs.
func addPGWIdentityAVPs(m *diam.Message, id PGWIdentity) {
	var mip []*diam.AVP
	if v4 := id.Address.To4(); v4 != nil {
		mip = append(mip, diam.NewAVP(avp.MIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(v4)))
	} else if v6 := id.Address.To16(); v6 != nil {
		mip = append(mip, diam.NewAVP(avp.MIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(v6)))
	}
	if id.Host != "" && id.Realm != "" {
		mip = append(mip, diam.NewAVP(avp.MIPHomeAgentHost, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(id.Realm)),
			diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(id.Host)),
		}}))
	}
	m.NewAVP(avp.MIP6AgentInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: mip})
	if id.VisitedNetworkIdentifier != "" {
		m.NewAVP(avp.VisitedNetworkIdentifier, avp.Mbit|avp.Vbit, vendor3GPP, datatype.OctetString(id.VisitedNetworkIdentifier))
	}
	if id.ContextIdentifier != 0 {
		m.NewAVP(avp.ContextIdentifier, avp.Mbit|avp.Vbit, vendor3GPP, datatype.Unsigned32(id.ContextIdentifier))
	}
	m.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String(id.APN))
}

// sendNOR routes and sends one Notify-Request whose procedure-specific AVPs
// are added by addAVPs, and waits for the Notify-Answer.
func (h *Handlers) sendNOR(ctx context.Context, dest roaming.S6aRequest, addAVPs func(*diam.Message), logFields ...zap.Field) (uint32, error) {
	if dest.SubscriberIMSI == "" {
		return 0, fmt.Errorf("s6a: NOR without IMSI")
	}
	realm := dest.DestinationRealm
	if realm == "" {
		realm = h.diameterCfg.OriginRealm
	}
	selected, err := h.selectPeer(realm)
	if err != nil {
		return 0, fmt.Errorf("s6a: route NOR for %s: %w", realm, err)
	}
	host := dest.DestinationHost
	if host == "" && realm == h.diameterCfg.OriginRealm {
		host = selected.DestinationHost
	}
	sid := h.newSessionID(dest.SubscriberIMSI)
	m := h.buildNOR(sid, dest.SubscriberIMSI, host, realm)
	addAVPs(m)

	ch := make(chan uint32, 1)
	h.pendingNOR.Store(sid, ch)
	defer h.pendingNOR.Delete(sid)
	if _, err := m.WriteTo(selected.Connection); err != nil {
		h.reportTransactionFailure(selected)
		return 0, fmt.Errorf("s6a: NOR write: %w", err)
	}
	metrics.S6aRequestsTotal.WithLabelValues("NOR", "sent").Inc()
	h.log.Info("s6a: NOR sent", append([]zap.Field{zap.String("imsi", dest.SubscriberIMSI), zap.String("session_id", sid),
		zap.String("destination_realm", realm)}, logFields...)...)
	select {
	case code := <-ch:
		return code, nil
	case <-ctx.Done():
		metrics.S6aRequestsTotal.WithLabelValues("NOA", "timeout").Inc()
		return 0, fmt.Errorf("s6a: NOA wait: %w", ctx.Err())
	}
}

// buildNOR builds the common Notify-Request header and AVPs; the caller adds
// Alert-Reason or the PGW identity.
func (h *Handlers) buildNOR(sid, imsi, destHost, destRealm string) *diam.Message {
	m := diam.NewRequest(diam.Notify, appIDS6a, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	m.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1)) // NO_STATE_MAINTAINED
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginRealm))
	h.addDestinationRouting(m, destHost, destRealm)
	m.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	return m
}

func (h *Handlers) handleNOA(_ diam.Conn, m *diam.Message) {
	var noa struct {
		SessionID          datatype.UTF8String `avp:"Session-Id"`
		ResultCode         uint32              `avp:"Result-Code"`
		ExperimentalResult struct {
			ExperimentalResultCode uint32 `avp:"Experimental-Result-Code"`
		} `avp:"Experimental-Result"`
	}
	if err := m.Unmarshal(&noa); err != nil {
		h.log.Warn("s6a: NOA decode failed", zap.Error(err))
		metrics.S6aRequestsTotal.WithLabelValues("NOA", "decode_error").Inc()
		return
	}
	code := noa.ResultCode
	if code == 0 {
		code = noa.ExperimentalResult.ExperimentalResultCode
	}
	status := "ok"
	if code != diam.Success {
		status = "error"
	}
	metrics.S6aRequestsTotal.WithLabelValues("NOA", status).Inc()
	h.log.Info("s6a: NOA received", zap.String("session_id", string(noa.SessionID)), zap.Uint32("result_code", code))
	v, ok := h.pendingNOR.Load(string(noa.SessionID))
	if !ok {
		h.log.Warn("s6a: late or unsolicited NOA", zap.String("session_id", string(noa.SessionID)))
		return
	}
	select {
	case v.(chan uint32) <- code:
	default:
	}
}
