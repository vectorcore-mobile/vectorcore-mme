package s1ap

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/diameter/s6a"
	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/nas/esm"
	"github.com/vectorcore/mme/internal/plmn"
	"github.com/vectorcore/mme/internal/roaming"
	"github.com/vectorcore/mme/internal/uecontext"
)

// pgwIdentityS6aClient is implemented by the S6a Diameter handlers.
type pgwIdentityS6aClient interface {
	SendNotifyPGWIdentity(ctx context.Context, dest roaming.S6aRequest, id s6a.PGWIdentity) (uint32, error)
}

const (
	// diameterErrorUnknownServingNode is TS 29.272 Experimental-Result
	// DIAMETER_ERROR_UNKNOWN_SERVING_NODE.
	diameterErrorUnknownServingNode uint32 = 5423
	pgwIdentityNotifyTimeout               = 10 * time.Second
)

// pgwIdentityNotifySkipReason decides whether the PDN GW identity of a PDN
// connection is sent to the HSS in a Notify-Request once its Modify Bearer
// Response is accepted (TS 23.401 §5.3.2.1 step 25, §5.10.2 step 15;
// TS 29.272 §5.2.5.1.2). It returns "" when the NOR is to be sent, else the
// reason it is not:
//   - the request type indicated handover (the HSS already has this PGW);
//   - the subscription does not allow handover to non-3GPP access
//     (Access-Restriction-Data bit 5, TS 29.272 §7.3.31);
//   - the PGW used is the one the HSS indicated;
//   - no PGW identity is known.
//
// "First PDN connection for the APN" always holds: the MME keeps one PDN
// connection per APN and replaces an old one before setting up a new one.
// Emergency PDN connections do not exist in this MME.
func pgwIdentityNotifySkipReason(pdn *uecontext.PDNContext, restriction gateway.AccessRestrictionData) string {
	switch {
	case pdn.PGWIdentityNotified:
		return "already_notified"
	case pdn.RequestType == esm.RequestTypeHandover || pdn.RequestType == esm.RequestTypeHandoverEmergency:
		return "handover"
	case restriction.HOToNon3GPPNotAllowed():
		return "ho_to_non3gpp_not_allowed"
	case pdn.PGWFromHSS:
		return "pgw_from_hss"
	case len(pdn.SelectedPGW) == 0 && pdn.SelectedPGWHost == "":
		return "no_pgw_identity"
	}
	return ""
}

// pgwRealmFromHost derives the Destination-Realm of MIP-Home-Agent-Host from
// the PGW FQDN: the EPC domain ("epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org")
// when the name lies in it (TS 23.003 EPC node names), else the name
// without its first label.
func pgwRealmFromHost(host string) string {
	host = strings.TrimSuffix(host, ".")
	if i := strings.Index(host, ".epc."); i >= 0 {
		return host[i+1:]
	}
	if i := strings.Index(host, "."); i >= 0 && i+1 < len(host) {
		return host[i+1:]
	}
	return ""
}

// visitedNetworkIdentifier encodes a PLMN as TS 29.272 §7.3.105
// Visited-Network-Identifier: "mnc<MNC>.mcc<MCC>.3gppnetwork.org" with a
// three-digit MNC (TS 23.003 §19.2).
func visitedNetworkIdentifier(p plmn.PLMN) string {
	if p.MCC == "" || p.MNC == "" {
		return ""
	}
	mnc := p.MNC
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	return fmt.Sprintf("mnc%s.mcc%s.3gppnetwork.org", mnc, p.MCC)
}

// maybeNotifyPGWIdentity sends the Notify-Request with the PDN GW identity
// for the PDN connection with default bearer ebi when
// pgwIdentityNotifySkipReason allows it. It runs the Diameter exchange in
// the background. The caller must not hold the UE lock.
func (s *Server) maybeNotifyPGWIdentity(ue *uecontext.Context, ebi uint8, log *zap.Logger) {
	notifier, ok := s.s6a.(pgwIdentityS6aClient)
	if !ok {
		return
	}
	ue.Lock()
	pdn := findPDNByLinkedEBILocked(ue, ebi)
	if pdn == nil {
		ue.Unlock()
		return
	}
	if reason := pgwIdentityNotifySkipReason(pdn, ue.AccessRestrictionData); reason != "" {
		ue.Unlock()
		log.Debug("s6a: no Notify-Request with the PDN GW identity",
			zap.String("apn", pdn.APN), zap.String("reason", reason))
		return
	}
	pdn.PGWIdentityNotified = true
	id := s6a.PGWIdentity{
		APN:     pdn.APN,
		Address: append(net.IP(nil), pdn.SelectedPGW...),
	}
	if cfg, ok := ue.SubscriberAPNConfigs[pdn.APN]; ok {
		id.ContextIdentifier = cfg.ContextIdentifier
	}
	// A static pgw_address leaves its configured host, usually an IP
	// literal, as the selection hostname: that is no FQDN.
	if host := strings.TrimSuffix(pdn.SelectedPGWHost, "."); host != "" && net.ParseIP(host) == nil {
		if realm := pgwRealmFromHost(host); realm != "" {
			id.Host, id.Realm = host, realm
		}
	}
	if id.Host == "" {
		// TS 29.272 Table 5.2.5.1.1/1: present when the PDN GW identity
		// contains no FQDN; the PGW's PLMN.
		pgwPLMN := plmn.PLMN{MCC: s.nfCfg.MCC, MNC: s.nfCfg.MNC}
		if pdn.LogicalPGWInterface == uecontext.LogicalPGWInterfaceS8 {
			pgwPLMN = pdn.PGWHPLMN
		}
		id.VisitedNetworkIdentifier = visitedNetworkIdentifier(pgwPLMN)
	}
	imsi := ue.IMSI
	ue.Unlock()

	dest, routed := s.routedS6aRequest(ue)
	if !routed {
		dest = roaming.S6aRequest{SubscriberIMSI: imsi}
	}
	go s.sendPGWIdentityNotify(notifier, ue, dest, id, log)
}

func (s *Server) sendPGWIdentityNotify(notifier pgwIdentityS6aClient, ue *uecontext.Context, dest roaming.S6aRequest, id s6a.PGWIdentity, log *zap.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), pgwIdentityNotifyTimeout)
	defer cancel()
	log = log.With(zap.String("imsi", dest.SubscriberIMSI), zap.String("apn", id.APN),
		zap.String("pgw_address", id.Address.String()), zap.String("pgw_host", id.Host))
	code, err := notifier.SendNotifyPGWIdentity(ctx, dest, id)
	switch {
	case err != nil:
		log.Warn("s6a: Notify-Request with the PDN GW identity failed", zap.Error(err))
	case code == diam.Success:
		log.Info("s6a: HSS stored the PDN GW identity")
	case code == diameterErrorUnknownServingNode:
		// TS 29.272 §5.2.5.1.2: the notification failed; mark the
		// subscriber "to be restored in HSS".
		ue.Lock()
		ue.SubscriberToBeRestoredInHSS = true
		ue.Unlock()
		log.Warn("s6a: HSS does not know this MME as serving node; subscriber marked to be restored in HSS",
			zap.Uint32("result_code", code))
	case code == diameterErrorUserUnknown:
		// TS 29.272 §5.2.5.1.2: detach the subscriber.
		log.Warn("s6a: HSS answered Notify-Request with user unknown; detaching", zap.Uint32("result_code", code))
		s.detachUEByNetwork(ue, "hss_user_unknown", log)
	default:
		// e.g. 5012 DIAMETER_UNABLE_TO_COMPLY: APN not subscribed and not
		// covered by a wildcard APN.
		log.Warn("s6a: HSS rejected the PDN GW identity", zap.Uint32("result_code", code))
	}
}
