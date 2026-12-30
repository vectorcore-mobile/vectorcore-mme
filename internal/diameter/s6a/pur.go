package s6a

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/diameter/peer"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/roaming"
	"github.com/vectorcore/mme/internal/uecontext"
)

// AVP codes of TS 29.272 table 7.3.1/1 that the go-diameter dictionary lacks.
const (
	avpEPSLocationInformation   = 1496
	avpMMELocationInformation   = 1600
	avpEUTRANCellGlobalIdentity = 1602
	avpTrackingAreaIdentity     = 1603
	avpAgeOfLocationInformation = 1611
)

// puaFlagFreezeMTMSI is bit 0 of the PUA-Flags (TS 29.272 table 7.3.48/1).
const puaFlagFreezeMTMSI = 1 << 0

// purAnswerTimeout is how long the GUTI of a purged UE is kept for the PUA.
const purAnswerTimeout = time.Minute

// pendingPUR is the GUTI of a purged UE: the UE context is usually gone when
// the PUA arrives.
type pendingPUR struct {
	guti  emm.GUTI
	timer *time.Timer
}

// SendPUR sends a Purge-UE-Request to the HSS (on UE detach).
func (h *Handlers) SendPUR(imsi string, guti *emm.GUTI, loc uecontext.LastKnownLocation) error {
	if !h.cfg.SendPUROnDetach {
		h.log.Debug("s6a: PUR disabled by config", zap.String("imsi", imsi))
		return nil
	}

	destinationRealm := h.diameterCfg.OriginRealm
	selected, err := h.selectPeer(destinationRealm)
	if err != nil {
		return err
	}

	m := h.buildPUR(imsi, selected.DestinationHost, destinationRealm, loc)

	if err := h.writePUR(selected, m, guti); err != nil {
		return err
	}
	h.log.Info("s6a: PUR sent", zap.String("imsi", imsi))
	return nil
}

// SendPURToHSS preserves the HSS decision made at identity verification.
func (h *Handlers) SendPURToHSS(req roaming.S6aRequest, guti *emm.GUTI, loc uecontext.LastKnownLocation) error {
	if !h.cfg.SendPUROnDetach {
		return nil
	}
	selected, err := h.selectPeer(req.DestinationRealm)
	if err != nil {
		return fmt.Errorf("s6a: route PUR for %s: %w", req.DestinationRealm, err)
	}
	destHost := req.DestinationHost
	if destHost == "" && req.DestinationRealm == h.diameterCfg.OriginRealm {
		destHost = selected.DestinationHost
	}
	m := h.buildPUR(req.SubscriberIMSI, destHost, req.DestinationRealm, loc)
	if err := h.writePUR(selected, m, guti); err != nil {
		return err
	}
	h.log.Info("s6a: PUR sent", zap.String("destination_realm", req.DestinationRealm))
	return nil
}

func (h *Handlers) writePUR(selected *peer.Peer, m *diam.Message, guti *emm.GUTI) error {
	sid := findSessionID(m)
	h.notePUR(sid, guti)
	if _, err := m.WriteTo(selected.Connection); err != nil {
		h.takePUR(sid)
		h.reportTransactionFailure(selected)
		return fmt.Errorf("s6a: PUR write: %w", err)
	}
	metrics.S6aRequestsTotal.WithLabelValues("PUR", "sent").Inc()
	return nil
}

func (h *Handlers) notePUR(sid string, guti *emm.GUTI) {
	if guti == nil || h.cfg.MTMSIFreezeTime <= 0 {
		return
	}
	h.pendingPUR.Store(sid, &pendingPUR{
		guti:  *guti,
		timer: time.AfterFunc(purAnswerTimeout, func() { h.pendingPUR.Delete(sid) }),
	})
}

func (h *Handlers) takePUR(sid string) (*emm.GUTI, bool) {
	v, ok := h.pendingPUR.LoadAndDelete(sid)
	if !ok {
		return nil, false
	}
	p := v.(*pendingPUR)
	p.timer.Stop()
	return &p.guti, true
}

func (h *Handlers) buildPUR(imsi, destHost, destRealm string, loc uecontext.LastKnownLocation) *diam.Message {
	sid := h.newSessionID(imsi)
	m := diam.NewRequest(diam.PurgeUE, appIDS6a, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.diameterCfg.OriginRealm))
	h.addDestinationRouting(m, destHost, destRealm)
	m.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	m.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	if eps := epsLocationInformation(loc); eps != nil {
		m.AddAVP(eps)
	}
	return m
}

// epsLocationInformation returns the EPS-Location-Information of a PUR, or nil
// if neither cell nor tracking area is known. TS 29.272 §5.2.1.3.1: it "shall
// contain the last known EPS-Location Information of the purged UE. Shall be
// present if available." The M bit must not be set (table 7.3.1/1).
func epsLocationInformation(loc uecontext.LastKnownLocation) *diam.AVP {
	if loc.ECGI == nil && loc.TAI == nil {
		return nil
	}
	var mme []*diam.AVP
	add := func(code uint32, data datatype.Type) {
		mme = append(mme, diam.NewAVP(code, avp.Vbit, vendor3GPP, data))
	}
	if c := loc.ECGI; c != nil {
		// TS 29.274 §8.21.5: PLMN and 4 octets, the first 4 bits spare.
		b := binary.BigEndian.AppendUint32(append([]byte(nil), c.PLMN[:]...), c.ECI&0x0FFFFFFF)
		add(avpEUTRANCellGlobalIdentity, datatype.OctetString(b))
	}
	if t := loc.TAI; t != nil {
		// TS 24.301 §9.9.3.32 without the IEI: PLMN and TAC.
		b := binary.BigEndian.AppendUint16(append([]byte(nil), t.PLMN[:]...), t.TAC)
		add(avpTrackingAreaIdentity, datatype.OctetString(b))
	}
	if loc.AgeMinutes != nil {
		add(avpAgeOfLocationInformation, datatype.Unsigned32(*loc.AgeMinutes))
	}
	return diam.NewAVP(avpEPSLocationInformation, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpMMELocationInformation, avp.Vbit, vendor3GPP, &diam.GroupedAVP{AVP: mme}),
	}})
}

func (h *Handlers) handlePUA(_ diam.Conn, m *diam.Message) {
	var pua struct {
		SessionID          datatype.UTF8String `avp:"Session-Id"`
		ResultCode         uint32              `avp:"Result-Code"`
		ExperimentalResult struct {
			ExperimentalResultCode uint32 `avp:"Experimental-Result-Code"`
		} `avp:"Experimental-Result"`
		PUAFlags uint32 `avp:"PUA-Flags"`
	}
	if err := m.Unmarshal(&pua); err != nil {
		h.log.Warn("s6a: PUA decode failed", zap.Error(err))
		metrics.S6aRequestsTotal.WithLabelValues("PUA", "decode_error").Inc()
		return
	}

	resultCode := pua.ResultCode
	if resultCode == 0 && pua.ExperimentalResult.ExperimentalResultCode != 0 {
		resultCode = pua.ExperimentalResult.ExperimentalResultCode
	}
	status := "ok"
	if resultCode != 0 && resultCode != diam.Success {
		status = "error"
	}
	metrics.S6aRequestsTotal.WithLabelValues("PUA", status).Inc()
	h.log.Info("s6a: PUA received",
		zap.String("session_id", string(pua.SessionID)),
		zap.Uint32("result_code", resultCode),
		zap.Uint32("pua_flags", pua.PUAFlags),
		zap.String("status", status))

	// TS 29.272 §5.2.1.3.2: on success "the MME shall check the PUA flag
	// "freeze M-TMSI", and if set freeze the M-TMSI i.e. block it for immediate
	// re-use".
	guti, ok := h.takePUR(string(pua.SessionID))
	if ok && resultCode == diam.Success && pua.PUAFlags&puaFlagFreezeMTMSI != 0 {
		h.ueManager.FreezeGUTI(guti, h.cfg.MTMSIFreezeTime)
		h.log.Info("s6a: M-TMSI of purged UE frozen",
			zap.String("mtmsi", fmt.Sprintf("0x%08x", guti.MTMSI)),
			zap.Duration("freeze_time", h.cfg.MTMSIFreezeTime))
	}
}
