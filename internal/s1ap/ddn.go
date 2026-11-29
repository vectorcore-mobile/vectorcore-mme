package s1ap

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/metrics"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	ddnPagingRetryTimerName   = "DDNPagingRetry"
	ddnPagingTimeoutTimerName = "DDNPagingTimeout"
)

func (s *Server) HandleDownlinkDataNotification(peer string, req *gtpv2.DownlinkDataNotification) {
	if req == nil {
		return
	}

	var ebi uint8
	if req.EBI != nil {
		ebi = *req.EBI
	}
	var arp uint8
	if req.ARP != nil {
		arp = *req.ARP
	}

	ue, pdn := s.findUEByLocalS11TEID(req.TEID, ebi)
	if ue == nil {
		s.log.Warn("s11: Downlink Data Notification UE lookup miss",
			zap.String("event", "ddn_received"),
			zap.String("peer", peer),
			zap.Uint32("header_teid", req.TEID),
			zap.Uint32("sequence", req.SeqNum),
			zap.Uint8("ebi", ebi),
			zap.Uint8("arp", arp))
		s.sendDDNAck(peer, req.TEID, req.SeqNum, gtpv2.CauseContextNotFound, nil)
		return
	}

	var (
		cause         uint8
		shouldPage    bool
		targets       []string
		txID          string
		attempt       uint8
		imsi          string
		emmState      emm.EMMState
		ecmState      emm.ECMState
		bindingGen    uint64
		duplicateType string
		joined        bool
		noENB         bool
		deferred      bool
	)

	now := time.Now()
	ue.Lock()
	imsi = ue.IMSI
	emmState = ue.EMMState
	ecmState = ue.ECMState
	bindingGen = ue.S1BindingGeneration
	cause = s.validateDDNLocked(ue, pdn, peer, req)
	if cause == gtpv2.CauseRequestAccepted && ue.ReachabilityState != "reachable" {
		// TS 23.401 §4.3.5: with PPF clear the MME shall not page an
		// unreachable UE and rejects the DDN. Preserve existing DDN handling
		// for reachable contexts rather than inventing a new cause.
		cause = gtpv2.CauseContextNotFound
	}
	if cause == gtpv2.CauseRequestAccepted && ecmState == emm.ECMConnected {
		cause = gtpv2.CauseRequestAccepted
	}
	if cause == gtpv2.CauseRequestAccepted && emmState != emm.StateRegistered {
		cause = gtpv2.CauseContextNotFound
	}
	if cause == gtpv2.CauseRequestAccepted && ecmState == emm.ECMConnected && ue.S1ReleasePending && s.pagingCfg.DDNEnabled {
		// TS 23.401 §5.3.5: Release Access Bearers has already made the S-GW
		// treat the UE as idle, but this MME keeps it ECM-CONNECTED until UE
		// Context Release Complete. Accept the DDN as a network-triggered
		// service request and page once the UE is ECM-IDLE
		// (settleDeferredDDNPaging). Deciding under the UE lock serialises
		// this with Release Complete.
		deferred = true
		key := ddnDuplicateKey(peer, req.TEID, req.SeqNum, ebi)
		tx := ue.DDNPaging
		if tx != nil && !ddnPagingTerminal(tx.Status) {
			joined = true
			duplicateType = "joined"
			if tx.DedupKeys == nil {
				tx.DedupKeys = make(map[string]time.Time)
			}
			if _, ok := tx.DedupKeys[key]; ok {
				duplicateType = "exact"
			}
			tx.DedupKeys[key] = now
			if tx.JoinedBearers == nil {
				tx.JoinedBearers = make(map[uint8]struct{})
			}
			if ebi != 0 {
				tx.JoinedBearers[ebi] = struct{}{}
			}
			if arp != 0 {
				tx.ARPRaw = arp
			}
			tx.LastDDNAt = now
			tx.LastAckCause = gtpv2.CauseRequestAccepted
		} else {
			tx = newDDNPagingTransactionLocked(ue, peer, req, now)
			tx.Status = uecontext.DDNPagingDeferred
			ue.DDNPaging = tx
			s.startDeferredDDNTimeoutLocked(ue, tx.ID)
		}
		txID = tx.ID
	}
	if cause == gtpv2.CauseRequestAccepted && ecmState == emm.ECMIdle && s.pagingCfg.DDNEnabled {
		tx := ue.DDNPaging
		key := ddnDuplicateKey(peer, req.TEID, req.SeqNum, ebi)
		if tx != nil && tx.DedupKeys != nil {
			if _, ok := tx.DedupKeys[key]; ok {
				duplicateType = "exact"
				tx.LastDDNAt = now
				tx.LastAckCause = gtpv2.CauseRequestAccepted
				txID = tx.ID
				attempt = tx.PagingAttemptCount
				ue.Unlock()
				s.log.Info("s11: duplicate DDN suppressed",
					zap.String("event", "ddn_duplicate"),
					zap.String("peer", peer),
					zap.Uint32("header_teid", req.TEID),
					zap.Uint32("sequence", req.SeqNum),
					zap.Uint8("ebi", ebi),
					zap.String("duplicate_type", duplicateType),
					zap.String("existing_transaction_id", txID),
					zap.String("paging_status", string(tx.Status)))
				s.sendDDNAck(peer, req.TEID, req.SeqNum, gtpv2.CauseRequestAccepted, nil)
				return
			}
		}
		if tx != nil && !ddnPagingTerminal(tx.Status) {
			duplicateType = "joined"
			joined = true
			tx.LastDDNAt = now
			tx.LastAckCause = gtpv2.CauseRequestAccepted
			if tx.DedupKeys == nil {
				tx.DedupKeys = make(map[string]time.Time)
			}
			tx.DedupKeys[key] = now
			if tx.JoinedBearers == nil {
				tx.JoinedBearers = make(map[uint8]struct{})
			}
			if ebi != 0 {
				tx.JoinedBearers[ebi] = struct{}{}
			}
			if arp != 0 {
				tx.ARPRaw = arp
			}
			txID = tx.ID
			attempt = tx.PagingAttemptCount
		} else {
			targets = s.findStrictENBsForTAILocked(ue)
			if len(targets) == 0 {
				noENB = true
				cause = gtpv2.CauseUnableToPageUE
			} else {
				tx = newDDNPagingTransactionLocked(ue, peer, req, now)
				ue.DDNPaging = tx
				ue.PagingAttempts = 1
				txID = tx.ID
				tx.Status = uecontext.DDNPagingPagingSent
				tx.PagingAttemptCount = 1
				tx.LastPagingAt = now
				attempt = 1
				shouldPage = true
			}
		}
	}
	ue.Unlock()

	s.log.Info("s11: Downlink Data Notification received",
		zap.String("event", "ddn_received"),
		zap.String("peer", peer),
		zap.Uint32("header_teid", req.TEID),
		zap.Uint32("sequence", req.SeqNum),
		zap.Uint8("ebi", ebi),
		zap.Uint8("arp", arp),
		zap.Uint32("mme_ue_id", ue.MMEUES1APID),
		zap.String("imsi", imsi),
		zap.Stringer("emm_state", emmState),
		zap.Stringer("ecm_state", ecmState))

	if cause != gtpv2.CauseRequestAccepted {
		s.sendDDNAck(peer, req.TEID, req.SeqNum, cause, nil)
		s.log.Info("s11: Downlink Data Notification response sent",
			zap.String("event", "ddn_response_sent"),
			zap.String("response_type", "ack"),
			zap.Uint8("cause", cause),
			zap.String("cause_name", gtpv2.CauseName(cause)),
			zap.Uint32("sequence", req.SeqNum),
			zap.Uint32("header_teid", req.TEID))
		if noENB {
			s.failDDNPaging(ue, txID, cause, "no_matching_enb")
		}
		return
	}

	if deferred {
		s.sendDDNAck(peer, req.TEID, req.SeqNum, cause, nil)
		s.log.Info("s11: DDN accepted during S1 release; paging deferred until ECM-IDLE",
			zap.String("event", "ddn_paging_deferred"),
			zap.String("transaction_id", txID),
			zap.Bool("joined", joined),
			zap.String("duplicate_type", duplicateType),
			zap.Uint32("sequence", req.SeqNum),
			zap.Uint32("header_teid", req.TEID))
		return
	}
	if ecmState == emm.ECMConnected {
		s.sendDDNAck(peer, req.TEID, req.SeqNum, cause, nil)
		s.log.Info("s11: DDN paging suppressed because UE is already connected",
			zap.String("event", "ddn_response_sent"),
			zap.String("response_type", "ack"),
			zap.Uint8("cause", cause),
			zap.String("cause_name", gtpv2.CauseName(cause)),
			zap.Uint32("sequence", req.SeqNum),
			zap.Uint32("header_teid", req.TEID))
		return
	}
	if joined {
		s.sendDDNAck(peer, req.TEID, req.SeqNum, cause, nil)
		s.log.Info("s11: DDN joined existing paging transaction",
			zap.String("event", "ddn_duplicate"),
			zap.String("duplicate_type", duplicateType),
			zap.String("existing_transaction_id", txID),
			zap.Uint8("paging_attempt", attempt))
		return
	}
	if !shouldPage {
		// An idle DDN must only be accepted after it has joined or initiated a
		// local paging procedure.  This also prevents a disabled feature flag
		// from silently acknowledging traffic that cannot be delivered.
		s.sendDDNAck(peer, req.TEID, req.SeqNum, gtpv2.CauseSystemFailure, nil)
		return
	}

	s.log.Info("s1ap: DDN paging started",
		zap.String("event", "ddn_paging_started"),
		zap.Uint32("mme_ue_id", ue.MMEUES1APID),
		zap.String("imsi", imsi),
		zap.String("transaction_id", txID),
		zap.Uint64("binding_generation", bindingGen),
		zap.Uint8("attempt", attempt),
		zap.Int("target_enb_count", len(targets)))
	sent := 0
	for _, addr := range targets {
		s.log.Info("s1ap: DDN paging target",
			zap.String("event", "ddn_paging_started"),
			zap.String("transaction_id", txID),
			zap.Uint8("attempt", attempt),
			zap.String("target_enb", addr))
		if err := s.sendPaging(addr, ue, s.log.With(
			zap.String("transaction_id", txID),
			zap.Uint8("paging_attempt", attempt),
		)); err != nil {
			s.log.Warn("s1ap: DDN paging target failed",
				zap.String("event", "ddn_paging_failed"),
				zap.String("transaction_id", txID),
				zap.String("target_enb", addr),
				zap.Error(err))
			continue
		}
		sent++
	}
	if sent == 0 {
		// The DDN has not been accepted yet: the negative Ack is the S-GW's
		// answer, so no Failure Indication follows.
		s.failDDNPagingWithIndication(ue, txID, gtpv2.CauseUnableToPageUE, "paging_transmit_failed", false)
		s.sendDDNAck(peer, req.TEID, req.SeqNum, gtpv2.CauseUnableToPageUE, nil)
		return
	}
	// A successful DDN Ack means that at least one applicable eNB association
	// accepted a correctly encoded, connectionless Paging PDU for transmission.
	s.sendDDNAck(peer, req.TEID, req.SeqNum, gtpv2.CauseRequestAccepted, nil)
	metrics.PagingTotal.WithLabelValues("sent").Inc()
	s.startDDNPagingTimers(ue, txID)
}

func (s *Server) validateDDNLocked(ue *uecontext.Context, pdn *uecontext.PDNContext, peer string, req *gtpv2.DownlinkDataNotification) uint8 {
	if ue == nil || pdn == nil {
		return gtpv2.CauseContextNotFound
	}
	if req.EBI != nil && *req.EBI == 0 {
		return gtpv2.CauseMandatoryIEIncorrect
	}
	if !sameGTPCPeer(peer, pdn.SGWAddress) {
		return gtpv2.CauseContextNotFound
	}
	if strings.Contains(pdn.State, "delete") || strings.Contains(pdn.State, "disconnect") {
		return gtpv2.CauseContextNotFound
	}
	if req.EBI != nil && *req.EBI != pdn.DefaultEBI {
		db := ue.DedicatedBearers[*req.EBI]
		if db == nil || db.LinkedEBI != pdn.DefaultEBI {
			return gtpv2.CauseContextNotFound
		}
	}
	return gtpv2.CauseRequestAccepted
}

func newDDNPagingTransactionLocked(ue *uecontext.Context, peer string, req *gtpv2.DownlinkDataNotification, now time.Time) *uecontext.DDNPagingTransaction {
	var ebi uint8
	if req.EBI != nil {
		ebi = *req.EBI
	}
	var arp uint8
	if req.ARP != nil {
		arp = *req.ARP
	}
	tx := &uecontext.DDNPagingTransaction{
		ID:                fmt.Sprintf("ddn-%d-%08x-%06x", ue.MMEUES1APID, req.TEID, req.SeqNum),
		SourcePeer:        peer,
		MMEControlTEID:    req.TEID,
		OriginalSequence:  req.SeqNum,
		InitialBearerEBI:  ebi,
		ARPRaw:            arp,
		FirstDDNAt:        now,
		LastDDNAt:         now,
		Status:            uecontext.DDNPagingPending,
		BindingGeneration: ue.S1BindingGeneration,
		LastAckCause:      gtpv2.CauseRequestAccepted,
		JoinedBearers:     make(map[uint8]struct{}),
		DedupKeys:         make(map[string]time.Time),
	}
	if ebi != 0 {
		tx.JoinedBearers[ebi] = struct{}{}
	}
	tx.DedupKeys[ddnDuplicateKey(peer, req.TEID, req.SeqNum, ebi)] = now
	return tx
}

func (s *Server) startDDNPagingTimers(ue *uecontext.Context, txID string) {
	ue.Lock()
	retry := s.pagingCfg.RetryInterval
	timeout := s.pagingCfg.TransactionTimeout
	ue.StartTimer(ddnPagingRetryTimerName, retry, func() {
		s.onDDNPagingRetry(ue, txID)
	})
	ue.StartTimer(ddnPagingTimeoutTimerName, timeout, func() {
		s.onDDNPagingTimeout(ue, txID)
	})
	ue.Unlock()
}

func (s *Server) onDDNPagingRetry(ue *uecontext.Context, txID string) {
	ue.Lock()
	tx := ue.DDNPaging
	if tx == nil || tx.ID != txID || ddnPagingTerminal(tx.Status) || tx.Status == uecontext.DDNPagingServiceRequest || tx.Status == uecontext.DDNPagingResumeInProgress {
		ue.Unlock()
		return
	}
	if tx.PagingAttemptCount >= s.pagingCfg.MaxAttempts {
		ue.Unlock()
		return
	}
	targets := s.findStrictENBsForTAILocked(ue)
	if len(targets) == 0 {
		// failDDNPaging marks the transaction, stops its timers and sends the
		// Failure Indication; it must see the transaction still open.
		ue.Unlock()
		s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "no_matching_enb")
		return
	}
	tx.PagingAttemptCount++
	tx.LastPagingAt = time.Now()
	tx.Status = uecontext.DDNPagingPagingSent
	ue.PagingAttempts = tx.PagingAttemptCount
	attempt := tx.PagingAttemptCount
	imsi := ue.IMSI
	ue.Unlock()

	s.log.Info("s1ap: DDN paging retry",
		zap.String("event", "ddn_paging_started"),
		zap.String("transaction_id", txID),
		zap.String("imsi", imsi),
		zap.Uint8("attempt", attempt),
		zap.Int("target_enb_count", len(targets)))
	sent := 0
	for _, addr := range targets {
		if err := s.sendPaging(addr, ue, s.log.With(
			zap.String("transaction_id", txID),
			zap.Uint8("paging_attempt", attempt),
		)); err != nil {
			s.log.Warn("s1ap: DDN paging retry target failed", zap.String("transaction_id", txID), zap.String("target_enb", addr), zap.Error(err))
			continue
		}
		sent++
	}
	if sent == 0 {
		s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "paging_transmit_failed")
		return
	}
	metrics.PagingTotal.WithLabelValues("retry").Inc()

	ue.Lock()
	if ue.DDNPaging != nil && ue.DDNPaging.ID == txID && !ddnPagingTerminal(ue.DDNPaging.Status) &&
		ue.DDNPaging.Status != uecontext.DDNPagingServiceRequest && ue.DDNPaging.Status != uecontext.DDNPagingResumeInProgress {
		ue.StartTimer(ddnPagingRetryTimerName, s.pagingCfg.RetryInterval, func() {
			s.onDDNPagingRetry(ue, txID)
		})
	}
	ue.Unlock()
}

// defaultDeferredDDNTimeout bounds a deferred DDN wake when no paging
// transaction timeout is configured.
const defaultDeferredDDNTimeout = 10 * time.Second

// startDeferredDDNTimeoutLocked arms the overall transaction bound for a
// deferred DDN so it fails if the S1 release never completes.
func (s *Server) startDeferredDDNTimeoutLocked(ue *uecontext.Context, txID string) {
	timeout := s.pagingCfg.TransactionTimeout
	if timeout <= 0 {
		timeout = defaultDeferredDDNTimeout
	}
	ue.StartTimer(ddnPagingTimeoutTimerName, timeout, func() {
		s.onDDNPagingTimeout(ue, txID)
	})
}

// settleDeferredDDNPaging resolves a DDN accepted during S1 release. It is
// called after every path that ends or advances the release: UE Context
// Release Complete (all branches), S1 Reset and SCTP association loss.
//   - UE now ECM-IDLE: page it exactly like an idle-mode DDN.
//   - release still pending: keep waiting and re-arm the bound (Release
//     Complete stops all UE timers).
//   - UE connected again on a live binding: the resumed access path carries
//     the data; complete the transaction.
func (s *Server) settleDeferredDDNPaging(ue *uecontext.Context, trigger string) {
	if ue == nil {
		return
	}
	ue.Lock()
	mmeUEID := ue.MMEUES1APID
	ue.Unlock()
	if current, ok := s.ueManager.GetByMMEID(mmeUEID); !ok || current != ue {
		return
	}

	ue.Lock()
	tx := ue.DDNPaging
	if tx == nil || tx.Status != uecontext.DDNPagingDeferred {
		ue.Unlock()
		return
	}
	txID := tx.ID
	if ue.ECMState != emm.ECMIdle {
		if ue.S1ReleasePending {
			s.startDeferredDDNTimeoutLocked(ue, txID)
			ue.Unlock()
			return
		}
		ue.Unlock()
		s.completeDDNPagingIfPending(ue, trigger+"-ue-connected", nil)
		return
	}
	if ue.EMMState != emm.StateRegistered || ue.ReachabilityState != "reachable" {
		ue.Unlock()
		s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "deferred_ue_not_pageable")
		return
	}
	targets := s.findStrictENBsForTAILocked(ue)
	if len(targets) == 0 {
		ue.Unlock()
		s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "no_matching_enb")
		return
	}
	now := time.Now()
	tx.Status = uecontext.DDNPagingPagingSent
	tx.PagingAttemptCount = 1
	tx.LastPagingAt = now
	ue.PagingAttempts = 1
	imsi := ue.IMSI
	waited := now.Sub(tx.FirstDDNAt)
	ue.Unlock()

	s.log.Info("s1ap: deferred DDN paging started",
		zap.String("event", "ddn_paging_started"),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.String("transaction_id", txID),
		zap.String("trigger", trigger),
		zap.Int64("deferred_ms", waited.Milliseconds()),
		zap.Int("target_enb_count", len(targets)))
	sent := 0
	for _, addr := range targets {
		if err := s.sendPaging(addr, ue, s.log.With(
			zap.String("transaction_id", txID),
			zap.Uint8("paging_attempt", 1),
		)); err != nil {
			s.log.Warn("s1ap: deferred DDN paging target failed",
				zap.String("event", "ddn_paging_failed"),
				zap.String("transaction_id", txID),
				zap.String("target_enb", addr),
				zap.Error(err))
			continue
		}
		sent++
	}
	if sent == 0 {
		s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "paging_transmit_failed")
		return
	}
	metrics.PagingTotal.WithLabelValues("sent").Inc()
	s.startDDNPagingTimers(ue, txID)
}

func (s *Server) onDDNPagingTimeout(ue *uecontext.Context, txID string) {
	s.failDDNPaging(ue, txID, gtpv2.CauseUnableToPageUE, "paging_timeout")
}

// failDDNPaging ends a DDN paging transaction that was already acknowledged
// with Request Accepted, and tells the S-GW with a Failure Indication.
func (s *Server) failDDNPaging(ue *uecontext.Context, txID string, cause uint8, reason string) {
	s.failDDNPagingWithIndication(ue, txID, cause, reason, true)
}

func (s *Server) failDDNPagingWithIndication(ue *uecontext.Context, txID string, cause uint8, reason string, indicate bool) {
	ue.Lock()
	tx := ue.DDNPaging
	if tx == nil || tx.ID != txID || ddnPagingTerminal(tx.Status) {
		ue.Unlock()
		return
	}
	var fi ddnFailureIndication
	if indicate {
		fi = ddnFailureIndicationLocked(ue, tx, reason)
	}
	tx.Status = uecontext.DDNPagingFailed
	if reason == "paging_timeout" {
		tx.Status = uecontext.DDNPagingTimedOut
	}
	tx.FailureCause = cause
	tx.FailureReason = reason
	attempts := tx.PagingAttemptCount
	elapsed := time.Since(tx.FirstDDNAt)
	ue.PagingAttempts = 0
	ue.StopTimer(ddnPagingRetryTimerName)
	ue.StopTimer(ddnPagingTimeoutTimerName)
	ue.Unlock()

	s.log.Warn("s1ap: DDN paging failed",
		zap.String("event", "ddn_paging_failed"),
		zap.String("transaction_id", txID),
		zap.String("reason", reason),
		zap.Uint8("attempts", attempts),
		zap.Int64("elapsed_ms", elapsed.Milliseconds()))
	if indicate {
		s.sendDDNFailureIndication(txID, fi)
	}
}

type ddnFailureIndication struct {
	peer  string
	teid  uint32
	cause uint8
	imsi  string
}

// ddnFailureIndicationLocked addresses the Failure Indication to the S11
// session that sent the DDN which opened the transaction. Paging that got no
// answer is "UE not responding"; any other post-accept failure is "Unable to
// page UE". When the session is no longer known the header TEID is zero and
// the IMSI identifies the UE (TS 29.274 §7.2.11.3).
func ddnFailureIndicationLocked(ue *uecontext.Context, tx *uecontext.DDNPagingTransaction, reason string) ddnFailureIndication {
	fi := ddnFailureIndication{peer: tx.SourcePeer, cause: gtpv2.CauseUnableToPageUE}
	if reason == "paging_timeout" {
		fi.cause = gtpv2.CauseUEIsNotResponding
	}
	for _, pdn := range ue.PDNs {
		if pdn != nil && pdn.LocalS11TEID != 0 && pdn.LocalS11TEID == tx.MMEControlTEID {
			fi.teid = pdn.SGWC_TEID
			break
		}
	}
	if fi.teid == 0 && ue.LocalS11TEID != 0 && ue.LocalS11TEID == tx.MMEControlTEID {
		fi.teid = ue.SGWC_TEID
	}
	if fi.teid == 0 {
		fi.imsi = ue.IMSI
	}
	return fi
}

func (s *Server) sendDDNFailureIndication(txID string, fi ddnFailureIndication) {
	if fi.peer == "" {
		return
	}
	resp, ok := s.s11.(S11DDNResponder)
	if !ok {
		return
	}
	if err := resp.SendDDNFailureIndication(fi.peer, fi.teid, 0, fi.cause, fi.imsi); err != nil {
		s.log.Warn("s11: failed to send DDN Failure Indication",
			zap.String("transaction_id", txID),
			zap.String("peer", fi.peer),
			zap.Uint32("sgw_s11_teid", fi.teid),
			zap.Uint8("cause", fi.cause),
			zap.Error(err))
		return
	}
	s.log.Info("s11: DDN Failure Indication sent",
		zap.String("event", "ddn_failure_indication_sent"),
		zap.String("transaction_id", txID),
		zap.String("peer", fi.peer),
		zap.Uint32("sgw_s11_teid", fi.teid),
		zap.Bool("imsi_included", fi.imsi != ""),
		zap.Uint8("cause", fi.cause),
		zap.String("cause_name", gtpv2.CauseName(fi.cause)))
}

func (s *Server) noteDDNServiceRequest(ue *uecontext.Context, enbUEID uint32, bindingGeneration uint64) {
	ue.Lock()
	tx := ue.DDNPaging
	if tx == nil || ddnPagingTerminal(tx.Status) {
		ue.Unlock()
		return
	}
	// A validated Service Request is the terminal response to network paging.
	// Change state under the UE lock so a racing timeout cannot win afterward.
	tx.Status = uecontext.DDNPagingCompleted
	tx.BindingGeneration = bindingGeneration
	tx.LastDDNAt = time.Now()
	txID := tx.ID
	mmeUEID := ue.MMEUES1APID
	imsi := ue.IMSI
	attempts := tx.PagingAttemptCount
	elapsed := time.Since(tx.FirstDDNAt)
	ue.PagingAttempts = 0
	ue.StopTimer(ddnPagingRetryTimerName)
	ue.StopTimer(ddnPagingTimeoutTimerName)
	ue.Unlock()
	metrics.PagingTotal.WithLabelValues("success").Inc()

	s.log.Info("s1ap: DDN paging correlated with Service Request",
		zap.String("event", "ddn_paging_service_request"),
		zap.String("transaction_id", txID),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.Uint32("new_enb_ue_id", enbUEID),
		zap.Uint64("binding_generation", bindingGeneration))
	s.log.Info("s1ap: DDN paging succeeded",
		zap.String("event", "ddn_paging_succeeded"),
		zap.String("transaction_id", txID),
		zap.Uint32("mme_ue_id", mmeUEID),
		zap.String("imsi", imsi),
		zap.Uint8("attempts", attempts),
		zap.Int64("response_time_ms", elapsed.Milliseconds()),
		zap.String("completion_trigger", "service_request"),
		zap.Uint32("new_enb_ue_id", enbUEID))
}

func (s *Server) noteDDNResumeInProgress(ue *uecontext.Context) {
	ue.Lock()
	if ue.DDNPaging != nil && !ddnPagingTerminal(ue.DDNPaging.Status) {
		ue.DDNPaging.Status = uecontext.DDNPagingResumeInProgress
	}
	ue.Unlock()
}

func (s *Server) completeDDNPagingIfPending(ue *uecontext.Context, trigger string, resumeEBIs []uint8) {
	ue.Lock()
	tx := ue.DDNPaging
	if tx == nil || ddnPagingTerminal(tx.Status) {
		ue.Unlock()
		return
	}
	tx.Status = uecontext.DDNPagingCompleted
	tx.LastDDNAt = time.Now()
	txID := tx.ID
	elapsed := time.Since(tx.FirstDDNAt)
	ue.PagingAttempts = 0
	ue.StopTimer(ddnPagingRetryTimerName)
	ue.StopTimer(ddnPagingTimeoutTimerName)
	ue.Unlock()

	s.log.Info("s1ap: DDN paging completed",
		zap.String("event", "ddn_paging_completed"),
		zap.String("transaction_id", txID),
		zap.Int64("elapsed_ms", elapsed.Milliseconds()),
		zap.Any("resume_ics_ebis", resumeEBIs),
		zap.String("trigger", trigger))
}

func (s *Server) failDDNPagingIfPending(ue *uecontext.Context, reason string) {
	if ue == nil {
		return
	}
	s.failDDNPaging(ue, currentDDNTransactionID(ue), gtpv2.CauseSystemFailure, reason)
}

func currentDDNTransactionID(ue *uecontext.Context) string {
	ue.Lock()
	defer ue.Unlock()
	if ue.DDNPaging == nil {
		return ""
	}
	return ue.DDNPaging.ID
}

func (s *Server) sendDDNAck(peer string, teid uint32, seq uint32, cause uint8, delayValue *uint8) {
	resp, ok := s.s11.(S11DDNResponder)
	if !ok {
		s.log.Warn("s11: DDN responder unavailable",
			zap.String("peer", peer),
			zap.Uint32("header_teid", teid),
			zap.Uint32("sequence", seq),
			zap.Uint8("cause", cause))
		return
	}
	if err := resp.SendDDNAck(peer, teid, seq, cause, delayValue); err != nil {
		s.log.Warn("s11: failed to send DDN Ack",
			zap.String("peer", peer),
			zap.Uint32("header_teid", teid),
			zap.Uint32("sequence", seq),
			zap.Uint8("cause", cause),
			zap.Error(err))
		return
	}
	s.log.Info("s11: Downlink Data Notification response sent",
		zap.String("event", "ddn_response_sent"),
		zap.String("response_type", "ack"),
		zap.Uint8("cause", cause),
		zap.String("cause_name", gtpv2.CauseName(cause)),
		zap.Uint32("sequence", seq),
		zap.Uint32("header_teid", teid))
}

func sameGTPCPeer(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	aa, errA := net.ResolveUDPAddr("udp", a)
	bb, errB := net.ResolveUDPAddr("udp", b)
	if errA != nil || errB != nil {
		return false
	}
	return aa.IP.Equal(bb.IP) && aa.Port == bb.Port
}

func ddnDuplicateKey(peer string, teid uint32, seq uint32, ebi uint8) string {
	return fmt.Sprintf("%s|%08x|%06x|%02x", peer, teid, seq, ebi)
}

func ddnPagingTerminal(status uecontext.DDNPagingStatus) bool {
	switch status {
	case uecontext.DDNPagingCompleted, uecontext.DDNPagingTimedOut, uecontext.DDNPagingFailed:
		return true
	default:
		return false
	}
}

func (s *Server) findStrictENBsForTAILocked(ue *uecontext.Context) []string {
	if ue == nil || ue.TAI == nil {
		if ue != nil {
			s.log.Warn("s1ap: paging initiation failed",
				zap.String("event", "paging_start_failed"),
				zap.String("reason", "missing_registered_tai"),
				zap.Uint32("mme_ue_id", ue.MMEUES1APID),
				zap.String("imsi", ue.IMSI))
		}
		return nil
	}
	ueMCC, ueMNC, ok := decodePagingPLMN(ue.TAI.PLMN)
	if !ok {
		s.log.Warn("s1ap: paging initiation failed",
			zap.String("event", "paging_start_failed"),
			zap.String("reason", "invalid_registered_tai_plmn"),
			zap.Uint32("mme_ue_id", ue.MMEUES1APID),
			zap.String("imsi", ue.IMSI),
			zap.String("tai_plmn_hex", hex.EncodeToString(ue.TAI.PLMN[:])),
			zap.Uint16("tac", ue.TAI.TAC))
		return nil
	}
	connected := 0
	var matched []string
	s.enbs.Range(func(_, val any) bool {
		enb := val.(*ENBContext)
		enb.mu.Lock()
		defer enb.mu.Unlock()
		connected++
		for _, sta := range effectiveRoutingTAs(enb) {
			for _, bp := range sta.BroadcastPLMNs {
				tacMatch := sta.TAC == ue.TAI.TAC
				plmnMatch := bp.MCC == ueMCC && bp.MNC == ueMNC
				s.log.Info("s1ap: DDN paging eNB TAI comparison",
					zap.String("event", "paging_target_compare"),
					zap.Uint32("mme_ue_id", ue.MMEUES1APID),
					zap.String("ue_plmn", ueMCC+"-"+ueMNC),
					zap.String("ue_plmn_hex", hex.EncodeToString(ue.TAI.PLMN[:])),
					zap.Uint16("ue_tac", ue.TAI.TAC),
					zap.String("enb_address", enb.RemoteAddr),
					zap.String("enb_plmn", bp.MCC+"-"+bp.MNC),
					zap.Uint16("enb_tac", sta.TAC),
					zap.Bool("plmn_match", plmnMatch),
					zap.Bool("tac_match", tacMatch),
					zap.Bool("match", plmnMatch && tacMatch))
				if tacMatch && plmnMatch {
					matched = append(matched, enb.RemoteAddr)
					return true
				}
			}
		}
		return true
	})
	if len(matched) == 0 {
		s.log.Warn("s1ap: paging initiation failed",
			zap.String("event", "paging_start_failed"),
			zap.String("reason", "no_enb_serving_tai"),
			zap.Uint32("mme_ue_id", ue.MMEUES1APID),
			zap.String("imsi", ue.IMSI),
			zap.String("tai_plmn", ueMCC+"-"+ueMNC),
			zap.String("tai_plmn_hex", hex.EncodeToString(ue.TAI.PLMN[:])),
			zap.Uint16("tac", ue.TAI.TAC),
			zap.Int("connected_enb_count", connected))
	}
	return matched
}

// decodePagingPLMN decodes the UE's NAS/TAI PLMN in the TS 24.008 TBCD
// ordering.  S1 Setup supported-TA records are already persisted as MCC/MNC
// strings, so comparing canonical digits avoids re-encoding those strings with
// a different legacy S1AP representation.
func decodePagingPLMN(plmn [3]byte) (mcc, mnc string, ok bool) {
	d1, d2 := plmn[0]&0x0f, plmn[0]>>4
	d3, d4 := plmn[1]&0x0f, plmn[1]>>4
	d5, d6 := plmn[2]&0x0f, plmn[2]>>4
	valid := func(d byte) bool { return d <= 9 }
	if !valid(d1) || !valid(d2) || !valid(d3) || !valid(d5) || !valid(d6) {
		return "", "", false
	}
	mcc = fmt.Sprintf("%d%d%d", d1, d2, d3)
	if d4 == 0x0f {
		return mcc, fmt.Sprintf("%d%d", d5, d6), true
	}
	if !valid(d4) {
		return "", "", false
	}
	return mcc, fmt.Sprintf("%d%d%d", d5, d6, d4), true
}
