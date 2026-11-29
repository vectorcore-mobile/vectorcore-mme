package s1ap

import (
	"bytes"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/uecontext"
)

// defaultT3460 is the Authentication Request supervision timer (TS 24.301
// Table 10.2.2: 6 s). Server.t3460 overrides it when set (tests).
const defaultT3460 = 6 * time.Second

func (s *Server) t3460Duration() time.Duration {
	if s.t3460 > 0 {
		return s.t3460
	}
	return defaultT3460
}

// t3460MaxRetransmissions: the Authentication Request is retransmitted four
// times; the fifth expiry aborts (TS 24.301 §5.4.2.7 item b).
const t3460MaxRetransmissions = 4

// startT3460 records the Authentication Request just built for the challenge
// identified by rand and starts T3460 for it.
func (s *Server) startT3460(ue *uecontext.Context, authReq, rand []byte, log *zap.Logger) {
	ue.Lock()
	defer ue.Unlock()
	ue.PendingAuthRequestNAS = append([]byte(nil), authReq...)
	ue.AuthRequestRetries = 0
	s.armT3460Locked(ue, append([]byte(nil), rand...), log)
}

func (s *Server) armT3460Locked(ue *uecontext.Context, rand []byte, log *zap.Logger) {
	ue.StartTimer(uecontext.TimerT3460, s.t3460Duration(), func() {
		s.onT3460Expiry(ue, rand, log)
	})
}

// stopT3460Locked stops T3460 and forgets the pending Authentication Request.
func stopT3460Locked(ue *uecontext.Context) {
	ue.StopTimer(uecontext.TimerT3460)
	ue.PendingAuthRequestNAS = nil
	ue.AuthRequestRetries = 0
}

// onT3460Expiry retransmits the Authentication Request, or on the fifth
// expiry aborts the authentication and attach procedures and releases the
// NAS signalling connection (TS 24.301 §5.4.2.7 item b).
func (s *Server) onT3460Expiry(ue *uecontext.Context, rand []byte, log *zap.Logger) {
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	if current, ok := s.ueManager.GetByMMEID(mmeUEID); !ok || current != ue {
		ue.Unlock()
		return
	}
	// Act only for the challenge this timer was started for.
	if ue.AttachStep != uecontext.AttachStepWaitingAuthResp || len(ue.PendingAuthRequestNAS) == 0 ||
		!bytes.Equal(ue.RAND, rand) {
		ue.Unlock()
		return
	}
	enbAddr, enbUEID, imsi := ue.ENBGlobalID, ue.ENBS1APID, ue.IMSI
	retries := ue.AuthRequestRetries
	if retries >= t3460MaxRetransmissions || enbAddr == "" {
		stopT3460Locked(ue)
		ue.RAND, ue.XRES, ue.AUTN = nil, nil, nil
		ue.AttachStep = uecontext.AttachStepNone
		ue.Unlock()
		log.Warn("s1ap: T3460 expired: no Authentication Response; aborting attach and releasing the NAS signalling connection",
			zap.String("imsi", imsi),
			zap.Uint8("retransmissions", retries),
			zap.Bool("s1_bound", enbAddr != ""))
		metrics.NASProceduresTotal.WithLabelValues("Authentication", "t3460_abort").Inc()
		if enbAddr != "" {
			s.sendUEContextReleaseCommandCause(enbAddr, mmeUEID, enbUEID, ies.CauseGroupNAS, ies.CauseNASUnspecified)
		}
		s.ueManager.Remove(ue)
		return
	}
	ue.AuthRequestRetries = retries + 1
	pdu := append([]byte(nil), ue.PendingAuthRequestNAS...)
	s.armT3460Locked(ue, rand, log)
	ue.Unlock()

	log.Info("s1ap: T3460 expired: retransmitting Authentication Request",
		zap.String("imsi", imsi),
		zap.Uint8("retransmission", retries+1))
	metrics.NASProceduresTotal.WithLabelValues("Authentication", "retransmitted").Inc()
	s.sendDownlinkNASTransport(enbAddr, mmeUEID, enbUEID, pdu)
}
