package s6a

import (
	"encoding/hex"
	"fmt"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/security"
	"github.com/vectorcore/mme/internal/roaming"
)

// SendAIR sends an Authentication-Information-Request to the HSS.
// The result arrives asynchronously via handleAIA → nas.HandleAIAResult.
func (h *Handlers) SendAIR(imsi string, plmn [3]byte, mmeUEID uint32) error {
	return h.sendAIR(imsi, plmn, mmeUEID, nil)
}

// SendResynchronizationAIR sends an AIR carrying Re-Synchronization-Info
// (RAND || AUTS, TS 29.272 §7.3.15) after a UE reported a synch failure
// (TS 33.401 §6.1.2, TS 24.301 §5.4.2.7 item e).
func (h *Handlers) SendResynchronizationAIR(imsi string, plmn [3]byte, mmeUEID uint32, resync []byte) error {
	if len(resync) != resynchronizationInfoLength {
		return fmt.Errorf("s6a: Re-Synchronization-Info length %d, want %d", len(resync), resynchronizationInfoLength)
	}
	return h.sendAIR(imsi, plmn, mmeUEID, resync)
}

func (h *Handlers) sendAIR(imsi string, plmn [3]byte, mmeUEID uint32, resync []byte) error {
	destinationRealm := h.diameterCfg.OriginRealm
	selected, err := h.selectPeer(destinationRealm)
	if err != nil {
		return err
	}

	sid := h.newSessionID(imsi)
	h.pendingAIR.Store(sid, mmeUEID)

	m := h.buildAIR(sid, imsi, plmn, selected.DestinationHost, destinationRealm, resync)

	if _, err := m.WriteTo(selected.Connection); err != nil {
		h.pendingAIR.Delete(sid)
		h.reportTransactionFailure(selected)
		return fmt.Errorf("s6a: AIR write: %w", err)
	}

	metrics.S6aRequestsTotal.WithLabelValues("AIR", "sent").Inc()
	h.log.Info("s6a: AIR sent",
		zap.String("imsi", imsi),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Bool("resynchronization", resync != nil),
		zap.String("visited_plmn_id_hex", hex.EncodeToString(plmn[:])))
	return nil
}

// SendAIRToHSS sends AIR using the verified subscriber HSS destination and
// the separately captured serving PLMN. It must be used for roaming traffic.
func (h *Handlers) SendAIRToHSS(req roaming.S6aRequest, mmeUEID uint32) error {
	return h.sendAIRToHSS(req, mmeUEID, nil)
}

// SendResynchronizationAIRToHSS is SendResynchronizationAIR on the verified
// roaming route.
func (h *Handlers) SendResynchronizationAIRToHSS(req roaming.S6aRequest, mmeUEID uint32, resync []byte) error {
	if len(resync) != resynchronizationInfoLength {
		return fmt.Errorf("s6a: Re-Synchronization-Info length %d, want %d", len(resync), resynchronizationInfoLength)
	}
	return h.sendAIRToHSS(req, mmeUEID, resync)
}

func (h *Handlers) sendAIRToHSS(req roaming.S6aRequest, mmeUEID uint32, resync []byte) error {
	encoded, err := security.EncodePLMN(req.VisitedPLMN.MCC, req.VisitedPLMN.MNC)
	if err != nil {
		return fmt.Errorf("s6a: encode visited PLMN: %w", err)
	}
	var visited [3]byte
	copy(visited[:], encoded)
	selected, err := h.selectPeer(req.DestinationRealm)
	if err != nil {
		return fmt.Errorf("s6a: route AIR for %s: %w", req.DestinationRealm, err)
	}
	sid := h.newSessionID(req.SubscriberIMSI)
	h.pendingAIR.Store(sid, mmeUEID)
	destHost := req.DestinationHost
	if destHost == "" && req.DestinationRealm == h.diameterCfg.OriginRealm {
		// Preserve established home direct-HSS behavior. Foreign realms never
		// borrow a selected peer host: a relay must remain routeable by realm.
		destHost = selected.DestinationHost
	}
	// A configured host is an HSS routing constraint. For a relay route it is
	// intentionally empty; do not substitute the relay's Origin-Host.
	m := h.buildAIR(sid, req.SubscriberIMSI, visited, destHost, req.DestinationRealm, resync)
	if _, err := m.WriteTo(selected.Connection); err != nil {
		h.pendingAIR.Delete(sid)
		h.reportTransactionFailure(selected)
		return fmt.Errorf("s6a: AIR write: %w", err)
	}
	metrics.S6aRequestsTotal.WithLabelValues("AIR", "sent").Inc()
	h.log.Info("s6a: AIR sent", zap.Uint32("mme_ue_id", mmeUEID), zap.String("destination_realm", req.DestinationRealm), zap.Bool("resynchronization", resync != nil), zap.String("visited_plmn_id_hex", hex.EncodeToString(visited[:])))
	return nil
}

// resynchronizationInfoLength is RAND (16) || AUTS (14), TS 29.272 §7.3.15.
const resynchronizationInfoLength = 30

func (h *Handlers) buildAIR(sessionID, imsi string, plmn [3]byte, destHost, destRealm string, resync []byte) *diam.Message {
	m := diam.NewRequest(diam.AuthenticationInformation, appIDS6a, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sessionID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginRealm))
	h.addDestinationRouting(m, destHost, destRealm)
	m.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	m.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1)) // NO_STATE_MAINTAINED
	m.NewAVP(avp.VisitedPLMNID, avp.Vbit|avp.Mbit, vendor3GPP, datatype.OctetString(plmn[:]))
	eutranInfo := []*diam.AVP{
		diam.NewAVP(avp.NumberOfRequestedVectors, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Unsigned32(h.cfg.AIR.RequestedVectors)),
		diam.NewAVP(avp.ImmediateResponsePreferred, avp.Vbit|avp.Mbit, vendor3GPP, datatype.Unsigned32(boolToUint32(h.cfg.AIR.ImmediateResponsePreferred))),
	}
	if resync != nil {
		eutranInfo = append(eutranInfo, diam.NewAVP(avp.ResynchronizationInfo, avp.Vbit|avp.Mbit, vendor3GPP, datatype.OctetString(resync)))
	}
	m.NewAVP(avp.RequestedEUTRANAuthenticationInfo, avp.Vbit|avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: eutranInfo})
	return m
}

// handleAIA processes an Authentication-Information-Answer from the HSS.
func (h *Handlers) handleAIA(c diam.Conn, m *diam.Message) {
	type EUtranVector struct {
		RAND  datatype.OctetString `avp:"RAND"`
		XRES  datatype.OctetString `avp:"XRES"`
		AUTN  datatype.OctetString `avp:"AUTN"`
		KASME datatype.OctetString `avp:"KASME"`
	}
	type AuthInfo struct {
		EUtranVector EUtranVector `avp:"E-UTRAN-Vector"`
	}
	type experimentalResult struct {
		ExperimentalResultCode uint32 `avp:"Experimental-Result-Code"`
	}
	type AIA struct {
		SessionID          string             `avp:"Session-Id"`
		ResultCode         uint32             `avp:"Result-Code"`
		ExperimentalResult experimentalResult `avp:"Experimental-Result"`
		AIs                []AuthInfo         `avp:"Authentication-Info"`
	}

	var aia AIA
	if err := m.Unmarshal(&aia); err != nil {
		h.log.Warn("s6a: AIA unmarshal error", zap.Error(err))
		metrics.S6aRequestsTotal.WithLabelValues("AIA", "error").Inc()
		return
	}

	v, ok := h.pendingAIR.LoadAndDelete(aia.SessionID)
	if !ok {
		h.log.Warn("s6a: AIA: no pending AIR for session", zap.String("session", aia.SessionID))
		return
	}
	mmeUEID := v.(uint32)

	metrics.S6aRequestsTotal.WithLabelValues("AIA", "ok").Inc()

	if aia.ResultCode != diam.Success || aia.ExperimentalResult.ExperimentalResultCode != 0 {
		errCode := aia.ResultCode
		if errCode == 0 {
			errCode = aia.ExperimentalResult.ExperimentalResultCode
		}
		h.log.Warn("s6a: AIA failure",
			zap.Uint32("result_code", errCode),
			zap.Uint32("mme_ue_id", mmeUEID))
		h.nas.HandleAIAResult(mmeUEID, nil, nil, nil, nil,
			fmt.Errorf("s6a: AIA result code %d", errCode))
		return
	}

	if len(aia.AIs) == 0 || len(aia.AIs[0].EUtranVector.RAND) == 0 {
		h.log.Warn("s6a: AIA: no authentication vectors", zap.Uint32("mme_ue_id", mmeUEID))
		h.nas.HandleAIAResult(mmeUEID, nil, nil, nil, nil,
			fmt.Errorf("s6a: AIA: no E-UTRAN vectors"))
		return
	}

	vec := aia.AIs[0].EUtranVector
	h.log.Info("s6a: AIA received", zap.Uint32("mme_ue_id", mmeUEID))
	h.log.Debug("s6a: AIA vector",
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Int("rand_len", len(vec.RAND)),
		zap.String("rand_hex", hex.EncodeToString([]byte(vec.RAND))),
		zap.Int("autn_len", len(vec.AUTN)),
		zap.String("autn_hex", hex.EncodeToString([]byte(vec.AUTN))),
		zap.Int("xres_len", len(vec.XRES)),
		zap.String("xres_hex", hex.EncodeToString([]byte(vec.XRES))),
		zap.Int("kasme_len", len(vec.KASME)),
		zap.String("kasme_hex", hex.EncodeToString([]byte(vec.KASME))))
	h.nas.HandleAIAResult(mmeUEID,
		[]byte(vec.RAND),
		[]byte(vec.XRES),
		[]byte(vec.AUTN),
		[]byte(vec.KASME),
		nil)
}
