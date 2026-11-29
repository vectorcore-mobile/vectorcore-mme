package s1ap

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
)

// sessionMBRCorrelationPrefix marks Modify Bearer Requests owned by a
// sessionMBRTransaction. Responses carrying this prefix are never handed to
// the legacy PDN-state MBR handler, even when they arrive after the
// transaction has already finished (for example after a timeout).
const sessionMBRCorrelationPrefix = "smbr:"

var errSessionMBRTimeout = errors.New("s11: Modify Bearer Response timeout")

var sessionMBRSeq atomic.Uint64

// sessionMBRResult is the outcome of one per-S-GW-session Modify Bearer Request.
type sessionMBRResult struct {
	SGWAddress string
	SGWC_TEID  uint32
	EBIs       []uint8
	Response   *gtpv2.ModifyBearerResponse
	Err        error
}

type sessionMBRLeg struct {
	correlationID string
	req           *gtpv2.ModifyBearerRequest
}

// sessionMBRTransaction tracks a set of Modify Bearer Requests, one per S-GW
// S11 session, that belong to a single procedure (X2 Path Switch, S1 Handover
// Notify). done is invoked exactly once, without any lock held, after every
// leg has an outcome or the timeout fires.
type sessionMBRTransaction struct {
	mu       sync.Mutex
	pending  map[string]*sessionMBRLeg
	results  []sessionMBRResult
	timer    *time.Timer
	finished bool
	done     func([]sessionMBRResult)
}

// sendSessionMBRs sends one MBR per request, tags each with a correlation ID
// and waits for all responses. Legs whose send fails are recorded as failed
// immediately; legs without a response when timeout expires are recorded with
// errSessionMBRTimeout.
func (s *Server) sendSessionMBRs(mmeUEID uint32, kind string, reqs []*gtpv2.ModifyBearerRequest, timeout time.Duration, done func([]sessionMBRResult)) {
	tx := &sessionMBRTransaction{
		pending: make(map[string]*sessionMBRLeg, len(reqs)),
		done:    done,
	}
	if len(reqs) == 0 {
		done(nil)
		return
	}
	seq := sessionMBRSeq.Add(1)
	legs := make([]*sessionMBRLeg, 0, len(reqs))
	for i, req := range reqs {
		leg := &sessionMBRLeg{
			correlationID: fmt.Sprintf("%s%s-%d-%d-%d", sessionMBRCorrelationPrefix, kind, mmeUEID, seq, i),
			req:           req,
		}
		req.CorrelationID = leg.correlationID
		tx.pending[leg.correlationID] = leg
		legs = append(legs, leg)
	}

	// Register every leg before the first send: a response may arrive before
	// the remaining requests have been sent.
	tx.mu.Lock()
	for _, leg := range legs {
		s.pendingSessionMBRs.Store(leg.correlationID, tx)
	}
	tx.timer = time.AfterFunc(timeout, func() { s.expireSessionMBRs(tx) })
	tx.mu.Unlock()

	for _, leg := range legs {
		if err := s.s11.SendMBR(mmeUEID, leg.req); err != nil {
			s.pendingSessionMBRs.Delete(leg.correlationID)
			s.completeSessionMBRLeg(tx, leg.correlationID, nil, err)
		}
	}
}

// handleSessionMBRResult routes a Modify Bearer Response to its owning
// transaction. It reports true for every correlation ID carrying the
// session-MBR prefix so late responses never reach the legacy handler.
func (s *Server) handleSessionMBRResult(mmeUEID uint32, correlationID string, resp *gtpv2.ModifyBearerResponse, err error) bool {
	if !strings.HasPrefix(correlationID, sessionMBRCorrelationPrefix) {
		return false
	}
	v, ok := s.pendingSessionMBRs.LoadAndDelete(correlationID)
	if !ok {
		s.log.Info("s11: late Modify Bearer Response for finished session transaction ignored",
			zap.Uint32("mme_ue_id", mmeUEID),
			zap.String("correlation_id", correlationID))
		return true
	}
	s.completeSessionMBRLeg(v.(*sessionMBRTransaction), correlationID, resp, err)
	return true
}

func (s *Server) completeSessionMBRLeg(tx *sessionMBRTransaction, correlationID string, resp *gtpv2.ModifyBearerResponse, err error) {
	tx.mu.Lock()
	leg, ok := tx.pending[correlationID]
	if !ok || tx.finished {
		tx.mu.Unlock()
		return
	}
	delete(tx.pending, correlationID)
	tx.results = append(tx.results, sessionMBRLegResult(leg.req, resp, err))
	finish := len(tx.pending) == 0
	if finish {
		tx.finished = true
		if tx.timer != nil {
			tx.timer.Stop()
		}
	}
	results := tx.results
	tx.mu.Unlock()
	if finish {
		tx.done(results)
	}
}

func (s *Server) expireSessionMBRs(tx *sessionMBRTransaction) {
	tx.mu.Lock()
	if tx.finished {
		tx.mu.Unlock()
		return
	}
	for id, leg := range tx.pending {
		s.pendingSessionMBRs.Delete(id)
		tx.results = append(tx.results, sessionMBRLegResult(leg.req, nil, errSessionMBRTimeout))
		delete(tx.pending, id)
	}
	tx.finished = true
	results := tx.results
	tx.mu.Unlock()
	tx.done(results)
}

// sessionMBRLegResult classifies one leg. A leg fails when the request could
// not be sent or timed out, the response is missing or carries a rejecting
// cause, or the S-GW rejected or removed any bearer that was requested.
func sessionMBRLegResult(req *gtpv2.ModifyBearerRequest, resp *gtpv2.ModifyBearerResponse, err error) sessionMBRResult {
	out := sessionMBRResult{
		SGWAddress: req.SGWAddress,
		SGWC_TEID:  req.SGWC_TEID,
		Response:   resp,
		Err:        err,
	}
	requested := make(map[uint8]struct{}, len(req.Bearers)+1)
	for _, b := range req.Bearers {
		out.EBIs = append(out.EBIs, b.EBI)
		requested[b.EBI] = struct{}{}
	}
	if len(req.Bearers) == 0 && req.EBI != 0 {
		out.EBIs = append(out.EBIs, req.EBI)
		requested[req.EBI] = struct{}{}
	}
	if out.Err != nil {
		return out
	}
	if resp == nil {
		out.Err = errors.New("s11: missing Modify Bearer Response")
		return out
	}
	if !gtpv2.IsAcceptedCause(resp.Cause) {
		out.Err = fmt.Errorf("s11: Modify Bearer rejected: cause=%d (%s)", resp.Cause, gtpv2.CauseName(resp.Cause))
		return out
	}
	for _, b := range resp.ModifiedBearers {
		if _, ok := requested[b.EBI]; !ok {
			continue
		}
		if b.Cause != 0 && !gtpv2.IsAcceptedCause(b.Cause) {
			out.Err = fmt.Errorf("s11: Modify Bearer rejected bearer EBI %d: cause=%d (%s)", b.EBI, b.Cause, gtpv2.CauseName(b.Cause))
			return out
		}
	}
	for _, b := range resp.RemovedBearers {
		if _, ok := requested[b.EBI]; ok {
			out.Err = fmt.Errorf("s11: Modify Bearer removed bearer EBI %d: cause=%d (%s)", b.EBI, b.Cause, gtpv2.CauseName(b.Cause))
			return out
		}
	}
	return out
}
