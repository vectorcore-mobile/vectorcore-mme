package s1ap

import (
	"context"
	"net"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gateway"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/uecontext"
)

// pgwFallback is what is needed to resend a Create Session Request with a
// newly selected PGW when the request went to a dynamically allocated HSS
// PDN GW for an initial request (TS 23.401 §4.3.8.1) and that PGW failed.
type pgwFallback struct {
	req       gateway.PGWRequest
	csr       gtpv2.CreateSessionRequest // as sent
	failedPGW net.IP
	attach    bool // the attach default PDN, else ue.PendingPDN
}

const pgwFallbackSelectionTimeout = 5 * time.Second

// armPGWFallback records the CSR about to be sent for mmeUEID when sel is a
// dynamically allocated HSS PGW of an initial request. It must be called
// before SendCSR so the response cannot overtake it; disarm it when SendCSR
// fails.
func (s *Server) armPGWFallback(mmeUEID uint32, sel *gateway.Selection, req gateway.PGWRequest, csr *gtpv2.CreateSessionRequest, attach bool) {
	if !gateway.SubscribedPGWFallbackAllowed(sel, req) {
		return
	}
	s.pgwFallbacks.Store(mmeUEID, &pgwFallback{
		req:       req,
		csr:       *csr,
		failedPGW: append(net.IP(nil), sel.Address...),
		attach:    attach,
	})
}

func (s *Server) disarmPGWFallback(mmeUEID uint32) {
	s.pgwFallbacks.Delete(mmeUEID)
}

// pgwFallbackCause reports whether a Create Session Response is a failure
// of the PGW side that another PGW may not have: the S-GW reports a failed
// or unanswered S5/S8 Create Session as "System failure" or "Remote peer not
// responding", and an overloaded/out-of-service PGW as "No resources
// available". Errors (no answer from the S-GW) and causes about the UE or
// the subscription are not retried.
func pgwFallbackCause(resp *gtpv2.CreateSessionResponse, err error) bool {
	if err != nil || resp == nil {
		return false
	}
	switch resp.Cause {
	case gtpv2.CauseSystemFailure, gtpv2.CauseNoResourcesAvailable, gtpv2.CauseRemotePeerNotResponding:
		return true
	}
	return false
}

// retryCSRWithoutSubscribedPGW takes the armed fallback for mmeUEID and, when
// the response is a PGW failure, selects a PGW without the HSS one and
// resends the Create Session Request to it. It returns true when the CSR was
// resent: the result then arrives through HandleCSRResult again, and no
// further fallback is armed for it.
func (s *Server) retryCSRWithoutSubscribedPGW(ue *uecontext.Context, mmeUEID uint32, resp *gtpv2.CreateSessionResponse, err error, log *zap.Logger) bool {
	v, ok := s.pgwFallbacks.LoadAndDelete(mmeUEID)
	if !ok {
		return false
	}
	fb := v.(*pgwFallback)
	if !pgwFallbackCause(resp, err) || s.gatewaySel == nil {
		return false
	}
	log = log.With(zap.String("apn", fb.req.APN), zap.String("failed_pgw", fb.failedPGW.String()),
		zap.Uint8("cause", resp.Cause), zap.String("cause_name", gtpv2.CauseName(resp.Cause)))

	req := fb.req
	req.ExcludeSubscribedPGW = true
	ctx, cancel := context.WithTimeout(context.Background(), pgwFallbackSelectionTimeout)
	defer cancel()
	sel, selErr := s.gatewaySel.SelectPGWFor(ctx, req)
	switch {
	case selErr != nil:
		metrics.PGWSubscribedFallbackTotal.WithLabelValues("selection_failed").Inc()
		log.Warn("s1ap: dynamic HSS PDN GW failed and no other PGW could be selected", zap.Error(selErr))
		return false
	case sel.Address.Equal(fb.failedPGW):
		metrics.PGWSubscribedFallbackTotal.WithLabelValues("same_pgw").Inc()
		log.Warn("s1ap: dynamic HSS PDN GW failed and normal selection gives the same PGW; not retrying")
		return false
	}

	ue.Lock()
	if fb.attach {
		ue.AttachSelectedPGW = append(net.IP(nil), sel.Address...)
		ue.AttachSelectedPGWHost = sel.Hostname
		ue.AttachPGWFromHSS = false
	}
	if pdn := ue.PendingPDN; pdn != nil {
		pdn.SelectedPGW = append(net.IP(nil), sel.Address...)
		pdn.PGWSelectionSource = sel.Source
		pdn.SelectedPGWHost = sel.Hostname
		pdn.PGWFromHSS = false
	}
	ue.Unlock()

	csr := fb.csr
	csr.PGWIP = append(net.IP(nil), sel.Address...)
	if sendErr := s.s11.SendCSR(mmeUEID, &csr); sendErr != nil {
		metrics.PGWSubscribedFallbackTotal.WithLabelValues("send_failed").Inc()
		log.Warn("s1ap: resending Create Session Request to the newly selected PGW failed", zap.Error(sendErr))
		return false
	}
	metrics.PGWSubscribedFallbackTotal.WithLabelValues("retried").Inc()
	log.Warn("s1ap: dynamic HSS PDN GW failed for an initial request; Create Session Request resent to a newly selected PGW",
		zap.String("pgw", sel.Address.String()), zap.String("source", sel.Source))
	return true
}
