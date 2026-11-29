package s1ap

import (
	"testing"
	"time"

	"github.com/vectorcore/mme/internal/config"
	"github.com/vectorcore/mme/internal/gtpv2"
	"github.com/vectorcore/mme/internal/nas/emm"
	"github.com/vectorcore/mme/internal/s1ap/ies"
	"github.com/vectorcore/mme/internal/s1ap/pdu"
	"github.com/vectorcore/mme/internal/uecontext"
)

const (
	rwPeer     = "10.90.250.59:2123"
	rwTEID     = uint32(0x0A0B0C0D)
	rwTAC      = uint16(42)
	rwENBUEID  = uint32(42)
	rwIMSEBI   = uint8(6)
	rwSeqFirst = uint32(0x20001)
)

// newReleaseWindowFixture returns a registered UE that is ECM-CONNECTED with
// an S1 release in progress: UE Context Release Request handled and Release
// Access Bearers sent, UE Context Release Complete not yet received.
func newReleaseWindowFixture(t *testing.T, addr string, timeout time.Duration) (*Server, *ddnMockS11, *uecontext.Context, chan []byte) {
	t.Helper()
	srv := newTAUTestServer()
	srv.pagingCfg = config.PagingConfig{
		DDNEnabled:         true,
		RetryInterval:      time.Second,
		MaxAttempts:        3,
		TransactionTimeout: timeout,
	}
	mock := &ddnMockS11{}
	srv.s11 = mock

	ue, _, _ := makeIdleRegisteredUE(srv, addr, rwTAC)
	ch := registerENBWithTAC(srv, addr, rwTAC)
	attachDDNPDN(ue, rwPeer, rwTEID, rwIMSEBI)

	ue.Lock()
	ue.ECMState = emm.ECMConnected
	ue.ENBGlobalID = addr
	ue.ENBS1APID = rwENBUEID
	ue.S1ReleasePending = true
	ue.S1ReleaseENBAddr = addr
	ue.S1ReleaseENBID = rwENBUEID
	ue.S1ReleaseGeneration = ue.S1BindingGeneration
	ue.S1BindingState = uecontext.S1BindingReleasePending
	ue.Unlock()

	t.Cleanup(func() {
		ue.Lock()
		ue.StopAllTimers()
		ue.Unlock()
	})
	return srv, mock, ue, ch
}

func sendRWDDN(srv *Server, seq uint32) {
	ebi := rwIMSEBI
	srv.HandleDownlinkDataNotification(rwPeer, &gtpv2.DownlinkDataNotification{TEID: rwTEID, SeqNum: seq, EBI: &ebi})
}

func releaseCompleteIEs(ue *uecontext.Context) []pdu.ProtocolIE {
	ue.Lock()
	mmeID := ue.MMEUES1APID
	ue.Unlock()
	return []pdu.ProtocolIE{
		{ID: pdu.IEMMEUES1APID, Value: ies.EncodeMMEUEApID(mmeID)},
		{ID: pdu.IEENBS1APID, Value: ies.EncodeENBUEApID(rwENBUEID)},
	}
}

// countPagings drains ch for wait and returns the number of S1AP Paging PDUs.
func countPagings(t *testing.T, ch chan []byte, wait time.Duration) int {
	t.Helper()
	n := 0
	deadline := time.After(wait)
	for {
		select {
		case raw := <-ch:
			msg, err := pdu.Decode(raw)
			if err != nil {
				t.Fatalf("decode S1AP PDU: %v", err)
			}
			if msg.ProcedureCode == pdu.ProcPaging {
				assertPagingMessageHasMandatoryIEs(t, raw)
				n++
			}
		case <-deadline:
			return n
		}
	}
}

func ddnStatus(ue *uecontext.Context) (uecontext.DDNPagingStatus, bool) {
	ue.Lock()
	defer ue.Unlock()
	if ue.DDNPaging == nil {
		return "", false
	}
	return ue.DDNPaging.Status, true
}

func assertAcks(t *testing.T, mock *ddnMockS11, n int) {
	t.Helper()
	if len(mock.ackCalls) != n {
		t.Fatalf("DDN Ack count = %d, want %d", len(mock.ackCalls), n)
	}
	for i, c := range mock.ackCalls {
		if c.cause != gtpv2.CauseRequestAccepted {
			t.Fatalf("DDN Ack %d cause = %d (%s), want Request Accepted", i, c.cause, gtpv2.CauseName(c.cause))
		}
	}
}

func TestDDNReleaseWindow_PagesAfterReleaseComplete(t *testing.T) {
	const addr = "10.10.30.1:36412"
	srv, mock, ue, ch := newReleaseWindowFixture(t, addr, 2*time.Second)

	sendRWDDN(srv, rwSeqFirst)

	assertAcks(t, mock, 1)
	if n := countPagings(t, ch, 60*time.Millisecond); n != 0 {
		t.Fatalf("paged %d times before Release Complete", n)
	}
	if st, ok := ddnStatus(ue); !ok || st != uecontext.DDNPagingDeferred {
		t.Fatalf("DDN status = %q (present=%v), want %q", st, ok, uecontext.DDNPagingDeferred)
	}

	srv.handleUEContextReleaseComplete(addr, nil, releaseCompleteIEs(ue))

	if n := countPagings(t, ch, 100*time.Millisecond); n != 1 {
		t.Fatalf("Paging count after Release Complete = %d, want 1", n)
	}
	ue.Lock()
	ecm := ue.ECMState
	ue.Unlock()
	if ecm != emm.ECMIdle {
		t.Fatalf("ECM state = %v, want idle", ecm)
	}
	if st, _ := ddnStatus(ue); st != uecontext.DDNPagingPagingSent {
		t.Fatalf("DDN status = %q, want %q", st, uecontext.DDNPagingPagingSent)
	}
}

func TestDDNReleaseWindow_SecondDDNJoinsAndPagesOnce(t *testing.T) {
	const addr = "10.10.30.2:36412"
	srv, mock, ue, ch := newReleaseWindowFixture(t, addr, 2*time.Second)

	sendRWDDN(srv, rwSeqFirst)
	sendRWDDN(srv, rwSeqFirst)   // exact retransmission
	sendRWDDN(srv, rwSeqFirst+1) // new DDN, same UE

	assertAcks(t, mock, 3)
	ue.Lock()
	txKeys := len(ue.DDNPaging.DedupKeys)
	ue.Unlock()
	if txKeys != 2 {
		t.Fatalf("deferred transaction dedup keys = %d, want 2", txKeys)
	}

	srv.handleUEContextReleaseComplete(addr, nil, releaseCompleteIEs(ue))
	if n := countPagings(t, ch, 100*time.Millisecond); n != 1 {
		t.Fatalf("Paging count = %d, want 1", n)
	}
}

func TestDDNReleaseWindow_ConnectedWithoutReleaseStillSuppressed(t *testing.T) {
	const addr = "10.10.30.3:36412"
	srv, mock, ue, ch := newReleaseWindowFixture(t, addr, 2*time.Second)
	ue.Lock()
	ue.S1ReleasePending = false
	ue.S1ReleaseENBAddr = ""
	ue.S1ReleaseENBID = 0
	ue.S1ReleaseGeneration = 0
	ue.S1BindingState = uecontext.S1BindingActive
	ue.Unlock()

	sendRWDDN(srv, rwSeqFirst)

	assertAcks(t, mock, 1)
	if n := countPagings(t, ch, 60*time.Millisecond); n != 0 {
		t.Fatalf("paged connected UE %d times", n)
	}
	if _, ok := ddnStatus(ue); ok {
		t.Fatal("DDN transaction created for connected UE without release")
	}
}

func TestDDNReleaseWindow_ENBResetPagesDeferredWake(t *testing.T) {
	const addr = "10.10.30.4:36412"
	srv, _, ue, ch := newReleaseWindowFixture(t, addr, 2*time.Second)

	sendRWDDN(srv, rwSeqFirst)
	srv.handleENBReset(addr)

	if n := countPagings(t, ch, 100*time.Millisecond); n != 1 {
		t.Fatalf("Paging count after S1 Reset = %d, want 1", n)
	}
	if st, _ := ddnStatus(ue); st != uecontext.DDNPagingPagingSent {
		t.Fatalf("DDN status = %q, want %q", st, uecontext.DDNPagingPagingSent)
	}
}

func TestDDNReleaseWindow_NoReleaseCompleteTimesOut(t *testing.T) {
	const addr = "10.10.30.5:36412"
	srv, _, ue, ch := newReleaseWindowFixture(t, addr, 80*time.Millisecond)

	sendRWDDN(srv, rwSeqFirst)

	if n := countPagings(t, ch, 200*time.Millisecond); n != 0 {
		t.Fatalf("paged %d times without Release Complete", n)
	}
	if st, _ := ddnStatus(ue); st != uecontext.DDNPagingTimedOut {
		t.Fatalf("DDN status = %q, want %q", st, uecontext.DDNPagingTimedOut)
	}
}

func TestDDNReleaseWindow_ReleaseCompleteRearmsTimeoutWhenStillPending(t *testing.T) {
	// A stale Release Complete for an older binding stops all UE timers but
	// leaves the current release pending; the deferred wake must keep its bound.
	const addr = "10.10.30.6:36412"
	srv, _, ue, _ := newReleaseWindowFixture(t, addr, 80*time.Millisecond)

	sendRWDDN(srv, rwSeqFirst)
	ue.Lock()
	ue.StopAllTimers()
	ue.Unlock()
	srv.settleDeferredDDNPaging(ue, "test")

	time.Sleep(200 * time.Millisecond)
	if st, _ := ddnStatus(ue); st != uecontext.DDNPagingTimedOut {
		t.Fatalf("DDN status = %q, want %q (bound not re-armed)", st, uecontext.DDNPagingTimedOut)
	}
}

func TestDDNReleaseWindow_ServiceRequestCompletesDeferredWake(t *testing.T) {
	const addr = "10.10.30.7:36412"
	srv, _, ue, ch := newReleaseWindowFixture(t, addr, 2*time.Second)

	sendRWDDN(srv, rwSeqFirst)
	ue.Lock()
	gen := ue.S1BindingGeneration
	ue.Unlock()
	srv.noteDDNServiceRequest(ue, 77, gen)

	if st, _ := ddnStatus(ue); st != uecontext.DDNPagingCompleted {
		t.Fatalf("DDN status = %q, want %q", st, uecontext.DDNPagingCompleted)
	}
	srv.handleUEContextReleaseComplete(addr, nil, releaseCompleteIEs(ue))
	if n := countPagings(t, ch, 100*time.Millisecond); n != 0 {
		t.Fatalf("paged %d times after Service Request completed the wake", n)
	}
}

func TestDDNReleaseWindow_UEReconnectedCompletesDeferredWake(t *testing.T) {
	const addr = "10.10.30.8:36412"
	srv, _, ue, ch := newReleaseWindowFixture(t, addr, 2*time.Second)

	sendRWDDN(srv, rwSeqFirst)
	// The release was superseded by a new live binding.
	ue.Lock()
	ue.S1ReleasePending = false
	ue.Unlock()
	srv.settleDeferredDDNPaging(ue, "test")

	if st, _ := ddnStatus(ue); st != uecontext.DDNPagingCompleted {
		t.Fatalf("DDN status = %q, want %q", st, uecontext.DDNPagingCompleted)
	}
	if n := countPagings(t, ch, 60*time.Millisecond); n != 0 {
		t.Fatalf("paged reconnected UE %d times", n)
	}
}
